//! Multi-seed L2 download. The signed distribution config may list seeds
//! beyond `peer`; each gets its own authenticated QUIC session, its own
//! live-session capability and its own normative per-peer request budget
//! (FEATURE_SWARM_SECURITY_PROFILES §11.8). Workers take segment indices
//! from one queue and the reader restores order within a bounded window, so
//! verification is unchanged: the Bao decoder still checks every byte
//! against the signed roots. A seed that fails or lacks a segment returns
//! it to the queue; a malformed or Bao-corrupt segment is attributed to the
//! seed that actually served it.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Condvar, Mutex};
use enclave_core::error::EnclaveError;

/// One additional signed seed route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2PeerRoute {
    /// Numeric QUIC peer, independent CA roots and certificate DNS name.
    pub peer: RegistryConfig,
    /// Independently provisioned remote Ed25519 public key.
    pub peer_ed25519_hex: String,
}

/// Seeds per download, `peer` included.
pub const MAX_PEERS: usize = 8;
/// Segments buffered ahead of the reader (4 MiB of encoded stream).
const WINDOW: u64 = 256;
/// Consecutive unavailable replies before a worker gives up on its seed.
const MAX_REFUSALS: u32 = 5;
/// Reconnects to the same seed after its connection is lost (B8.2). A lost
/// connection is local evidence about this path, never blame for the seed.
const MAX_RECONNECTS: u32 = 3;
/// Errors that mean the QUIC connection or stream was lost, not a refusal
/// or bad data: only these reconnect.
fn is_connection_loss(error: &EnclaveError) -> bool {
    ["L2_STREAM", "L2_FRAME_WRITE", "L2_FRAME_READ"].iter().any(|reason| error.is(reason))
}

/// Validate the additional routes against the primary peer.
pub(super) fn validate_routes(cfg: &L2QuicConfig) -> EnclaveResult<()> {
    if cfg.additional_peers.len() >= MAX_PEERS {
        fail!(EINVAL, "L2_PEER_LIMIT");
    }
    let mut keys = BTreeSet::from([key32(&cfg.peer_ed25519_hex)?]);
    for route in &cfg.additional_peers {
        route.peer.validate()?;
        if !keys.insert(key32(&route.peer_ed25519_hex)?) {
            fail!(EINVAL, "L2_PEER_DUPLICATE");
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Route<'a> {
    peer: &'a RegistryConfig,
    key_hex: &'a str,
    key: [u8; 32],
}

struct Identity<'a> {
    cfg: &'a L2QuicConfig,
    cert: &'a [u8],
    seed: &'a [u8; 32],
    holder: &'a SigningKey,
    client_key: [u8; 32],
    namespace: &'a str,
    deadline: Instant,
}

#[derive(Default)]
struct StripeState {
    next: u64,
    consumed: u64,
    retry: BTreeSet<u64>,
    done: BTreeMap<u64, (usize, Vec<u8>)>,
    live: usize,
    stopped: bool,
    abort: Option<EnclaveError>,
    malformed: Option<(usize, u64, Vec<u8>)>,
    last_error: Option<EnclaveError>,
    exporters: BTreeMap<usize, [u8; 32]>,
}

struct Stripe {
    root: String,
    total: u64,
    segments: u64,
    state: Mutex<StripeState>,
    ready: Condvar,
}

impl Stripe {
    /// Workers start at `cached`: earlier segments replay from the cache.
    fn new(root: &str, total: u64, workers: usize, cached: u64) -> Self {
        Self {
            root: root.into(),
            total,
            segments: total.div_ceil(SEGMENT as u64),
            state: Mutex::new(StripeState { live: workers, next: cached, ..Default::default() }),
            ready: Condvar::new(),
        }
    }
    fn lock(&self) -> EnclaveResult<std::sync::MutexGuard<'_, StripeState>> {
        self.state.lock().map_err(|_| err!(EIO, "L2_STRIPE_POISONED"))
    }
    fn stop(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.stopped = true;
        }
        self.ready.notify_all();
    }
    fn expected(&self, index: u64) -> usize {
        (self.total - index * SEGMENT as u64).min(SEGMENT as u64) as usize
    }
    /// Next index for a worker, or None when nothing remains or it must stop.
    fn take(&self, deadline: Instant) -> EnclaveResult<Option<u64>> {
        let mut st = self.lock()?;
        loop {
            if st.stopped || st.abort.is_some() {
                return Ok(None);
            }
            if let Some(index) = st.retry.pop_first() {
                return Ok(Some(index));
            }
            if st.next < self.segments && st.next < st.consumed + WINDOW {
                st.next += 1;
                return Ok(Some(st.next - 1));
            }
            if st.next >= self.segments {
                return Ok(None);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                fail!(ETIMEDOUT, "L2_DEADLINE");
            }
            st = self.ready.wait_timeout(st, left).map_err(|_| err!(EIO, "L2_STRIPE_POISONED"))?.0;
        }
    }
    fn worker_gone(&self, seed: &str, error: Option<EnclaveError>, returned: Option<u64>) {
        if let Some(error) = &error {
            // Seed key prefix and refusal reason only: public metadata.
            eprintln!("L2_SEED_WORKER_STOPPED unix={} seed={} reason={}", now_ms().unwrap_or(0) / 1000, &seed[..seed.len().min(16)], error.reason);
        }
        if let Ok(mut st) = self.state.lock() {
            st.live = st.live.saturating_sub(1);
            if let Some(index) = returned {
                st.retry.insert(index);
            }
            if error.is_some() {
                st.last_error = error;
            }
        }
        self.ready.notify_all();
    }
}

struct Session {
    runtime: tokio::runtime::Runtime,
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    hello: SessionHello,
}

fn connect(id: &Identity<'_>, route: Route<'_>) -> EnclaveResult<Session> {
    let tls = client_tls(route.peer, id.cert, id.seed)?;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| err!(EINVAL, "L2_QUIC_CONFIG"))?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| err!(EIO, "L2_RUNTIME"))?;
    let address: SocketAddr = route.peer.address.parse().map_err(|_| err!(EINVAL, "L2_ADDRESS"))?;
    let step = |timeout_ms: u64| {
        id.deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(timeout_ms))
    };
    let (endpoint, connection, hello) = runtime.block_on(async {
        // Connected, never bound (connected_udp.rs).
        let mut endpoint = crate::transport::connected_udp::client_endpoint(address)?;
        let mut client = quinn::ClientConfig::new(Arc::new(crypto));
        client.transport_config(crate::transport::quic::client_transport()?);
        endpoint.set_default_client_config(client);
        let connecting = endpoint
            .connect(address, &route.peer.server_name)
            .map_err(|_| err!(EIO, "L2_CONNECT"))?;
        let connection = tokio::time::timeout(step(route.peer.timeout_ms), connecting)
            .await
            .map_err(|_| err!(ETIMEDOUT, "L2_DEADLINE"))?
            .map_err(|_| err!(EACCES, "L2_HANDSHAKE"))?;
        let (peer, peer_shard, exporter) = connection_peer(&connection)?;
        if peer != route.key || peer_shard != id.cfg.shard {
            fail!(EACCES, "L2_PEER_PIN_OR_SHARD");
        }
        let bytes = tokio::time::timeout(step(route.peer.timeout_ms), exchange(&connection, b"hello"))
            .await
            .map_err(|_| err!(ETIMEDOUT, "L2_DEADLINE"))??;
        let hello: SessionHello = serde_json::from_slice(&bytes).map_err(|_| err!(EACCES, "L2_HELLO"))?;
        hello.verify()?;
        if hello.server_key != peer || hello.client_key != id.client_key || hello.exporter != exporter || hello.shard != id.cfg.shard {
            fail!(EACCES, "L2_HELLO_BINDING");
        }
        Ok::<_, EnclaveError>((endpoint, connection, hello))
    })?;
    Ok(Session { runtime, endpoint, connection, hello })
}

impl Session {
    fn close(self) {
        self.connection.close(0u32.into(), b"finished");
        self.runtime.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(1), self.endpoint.wait_idle()).await;
        });
    }
}

enum SegmentError {
    Malformed(EnclaveError, Vec<u8>),
    Other(EnclaveError),
}

struct Worker<'a> {
    id: &'a Identity<'a>,
    route: Route<'a>,
    session: &'a Session,
    request: L2ChunkRequest,
    token: Biscuit,
    seq: u64,
    renew_at: Instant,
}

impl<'a> Worker<'a> {
    fn grant(id: &Identity<'_>, session: &Session, request: &L2ChunkRequest) -> EnclaveResult<Biscuit> {
        issuer_grant(id.cfg, id.cert, id.seed, &GrantRequest { session: session.hello.clone(), request: request.clone() }, id.deadline)
    }
    fn new(id: &'a Identity<'a>, route: Route<'a>, session: &'a Session, root: &str) -> EnclaveResult<Self> {
        let request = L2ChunkRequest {
            namespace_id: id.namespace.into(),
            root_hash: root.into(),
            slice_index: 0,
            pop_biscuit_token: None,
            client_node_id: hex::encode(id.client_key),
        };
        let token = Self::grant(id, session, &request)?;
        Ok(Self { id, route, session, request, token, seq: 0, renew_at: Instant::now() + Duration::from_millis(CAPABILITY_REFRESH_MS) })
    }
    fn segment(&mut self, index: u64, expected: usize) -> Result<Vec<u8>, SegmentError> {
        let other = SegmentError::Other;
        crate::transport::quota::pace_peer_request(self.route.key_hex, self.id.deadline).map_err(other)?;
        self.request.slice_index = index;
        if Instant::now() >= self.renew_at {
            self.request.pop_biscuit_token = None;
            self.token = Self::grant(self.id, self.session, &self.request).map_err(other)?;
            self.renew_at = Instant::now() + Duration::from_millis(CAPABILITY_REFRESH_MS);
            self.seq = 0;
        }
        let clock = WireClock { utc_epoch_ms_expiry: Some(now_ms().map_err(other)? + 30_000), max_ttl_ms: Some(30_000), skew_ms: Some(2_000), ..Default::default() };
        let args = self.request.capability_args().map_err(other)?;
        let wire = pop_biscuit::make_call_sealed(&self.token, self.id.holder, &self.session.hello.exporter, &args, self.seq, Transport::MtlsExporter, clock).map_err(other)?;
        self.request.pop_biscuit_token = Some(wire.to_cbor().map_err(other)?);
        self.seq = self.seq.checked_add(1).ok_or_else(|| SegmentError::Other(err!(E2BIG, "L2_SEQUENCE")))?;
        let mut bytes = Vec::new();
        ciborium::into_writer(&self.request, &mut bytes).map_err(|_| SegmentError::Other(err!(EINVAL, "L2_REQUEST")))?;
        let left = self.id.deadline.saturating_duration_since(Instant::now()).min(Duration::from_millis(self.route.peer.timeout_ms));
        let response = self
            .session
            .runtime
            .block_on(async { tokio::time::timeout(left, exchange(&self.session.connection, &bytes)).await })
            .map_err(|_| SegmentError::Other(err!(ETIMEDOUT, "L2_DEADLINE")))?
            .map_err(other)?;
        if crate::transport::constant_time::is_unavailable_frame(&response) {
            return Err(SegmentError::Other(err!(EACCES, "CHUNK_UNAVAILABLE")));
        }
        if response.len() != expected + 8 || u64::from_be_bytes(response[..8].try_into().unwrap_or_default()) != index {
            return Err(SegmentError::Malformed(err!(EACCES, "L2_RESPONSE_LENGTH"), response));
        }
        Ok(response[8..].to_vec())
    }
}

fn run_worker(id: &Identity<'_>, route: Route<'_>, index: usize, stripe: &Stripe) {
    let mut reconnects = 0u32;
    loop {
        let session = match connect(id, route) {
            Ok(session) => session,
            Err(error) => return stripe.worker_gone(route.key_hex, Some(error), None),
        };
        if let Ok(mut st) = stripe.state.lock() {
            st.exporters.insert(index, session.hello.exporter);
        }
        let outcome = work(id, route, index, stripe, &session);
        session.close();
        match outcome {
            // A lost connection (for example while the download waited on a
            // custody prompt) reconnects instead of retiring this seed.
            (Some(error), returned) if is_connection_loss(&error) && reconnects < MAX_RECONNECTS => {
                reconnects += 1;
                eprintln!("L2_SEED_WORKER_RECONNECT unix={} seed={} reason={} attempt={reconnects}",
                    now_ms().unwrap_or(0) / 1000, &route.key_hex[..route.key_hex.len().min(16)], error.reason);
                if let Some(segment) = returned {
                    if let Ok(mut st) = stripe.state.lock() {
                        st.retry.insert(segment);
                    }
                    stripe.ready.notify_all();
                }
                std::thread::sleep(Duration::from_millis(500 * u64::from(reconnects)));
            }
            (error, returned) => return stripe.worker_gone(route.key_hex, error, returned),
        }
    }
}

/// One session's work: segments until done, refused or failed.
fn work(id: &Identity<'_>, route: Route<'_>, index: usize, stripe: &Stripe, session: &Session) -> (Option<EnclaveError>, Option<u64>) {
    (|| {
        let mut worker = match Worker::new(id, route, session, &stripe.root) {
            Ok(worker) => worker,
            Err(error) => return (Some(error), None),
        };
        let mut refusals = 0u32;
        loop {
            let segment = match stripe.take(id.deadline) {
                Ok(Some(segment)) => segment,
                Ok(None) => return (None, None),
                Err(error) => return (Some(error), None),
            };
            match worker.segment(segment, stripe.expected(segment)) {
                Ok(bytes) => {
                    refusals = 0;
                    if let Ok(mut st) = stripe.state.lock() {
                        st.done.insert(segment, (index, bytes));
                    }
                    stripe.ready.notify_all();
                }
                Err(SegmentError::Malformed(error, response)) => {
                    if let Ok(mut st) = stripe.state.lock() {
                        st.malformed = Some((index, segment, response));
                        st.abort = Some(error.clone());
                    }
                    return (Some(error), None);
                }
                // Unavailable is padded and indistinguishable from throttling:
                // return the segment, back off, and give up on this seed only
                // after repeated refusals.
                Err(SegmentError::Other(error)) if error.is("CHUNK_UNAVAILABLE") && refusals < MAX_REFUSALS => {
                    refusals += 1;
                    if let Ok(mut st) = stripe.state.lock() {
                        st.retry.insert(segment);
                    }
                    stripe.ready.notify_all();
                    std::thread::sleep(Duration::from_millis(500 * u64::from(refusals)));
                }
                Err(SegmentError::Other(error)) => return (Some(error), Some(segment)),
            }
        }
    })()
}

/// The sequential stream the Bao decoder reads, with per-segment provenance.
struct StripeReader<'a> {
    stripe: &'a Stripe,
    deadline: Instant,
    buffer: io::Cursor<Vec<u8>>,
    /// (seed index, segment, bytes) of the last segment read; a cached
    /// segment has seed index `CACHED` and is never attributed.
    last: Option<(usize, u64, Vec<u8>)>,
    cache: Option<crate::transport::resume::SegmentCache>,
}

/// Seed index recorded for a segment replayed from the resume cache.
const CACHED: usize = usize::MAX;

impl StripeReader<'_> {
    fn next_segment(&mut self) -> EnclaveResult<Option<Vec<u8>>> {
        let mut st = self.stripe.lock()?;
        loop {
            if st.consumed == self.stripe.segments {
                return Ok(None);
            }
            if let Some(error) = &st.abort {
                return Err(error.clone());
            }
            let consumed = st.consumed;
            if let Some(cache) = self.cache.as_ref().filter(|c| consumed < c.initial()) {
                let bytes = cache.read(consumed)?;
                st.consumed += 1;
                drop(st);
                self.stripe.ready.notify_all();
                self.last = Some((CACHED, consumed, bytes.clone()));
                return Ok(Some(bytes));
            }
            if let Some((peer, bytes)) = st.done.remove(&consumed) {
                st.consumed += 1;
                drop(st);
                self.stripe.ready.notify_all();
                if let Some(cache) = self.cache.as_mut() {
                    cache.append(consumed, &bytes)?;
                }
                self.last = Some((peer, consumed, bytes.clone()));
                return Ok(Some(bytes));
            }
            if st.live == 0 {
                // Every worker gave up; a refusal is not corruption.
                return Err(st.last_error.clone().map_or_else(|| err!(EIO, "L2_PEERS_EXHAUSTED"), crate::transport::stream_error::refusal));
            }
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                fail!(ETIMEDOUT, "L2_DEADLINE");
            }
            st = self.stripe.ready.wait_timeout(st, left).map_err(|_| err!(EIO, "L2_STRIPE_POISONED"))?.0;
        }
    }
}

impl Read for StripeReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.buffer.position() as usize == self.buffer.get_ref().len() {
            match self.next_segment().map_err(crate::transport::stream_error::to_io)? {
                Some(bytes) => self.buffer = io::Cursor::new(bytes),
                None => return Ok(0),
            }
        }
        self.buffer.read(out)
    }
}

/// Striped fetch over `peer` plus `additional_peers`. Quarantined seeds are
/// skipped; at least one clean seed is required.
#[allow(clippy::too_many_arguments)]
pub(super) fn fetch(
    cfg: &L2QuicConfig,
    tf: &TargetFile,
    target: &EncryptedTarget,
    key: &SecretKey32,
    accept: impl FnMut(&[u8]) -> EnclaveResult<()>,
    stops: &Arc<crate::transport::quic_poison::ProcessPeerStops>,
    cert: &[u8],
    seed: &[u8; 32],
    holder: &SigningKey,
    client_key: [u8; 32],
    resume: Option<&std::path::Path>,
) -> EnclaveResult<()> {
    validate_routes(cfg)?;
    if let Some(dir) = resume {
        crate::transport::resume::prune(dir);
    }
    let mut routes = vec![Route { peer: &cfg.peer, key_hex: &cfg.peer_ed25519_hex, key: key32(&cfg.peer_ed25519_hex)? }];
    for route in &cfg.additional_peers {
        routes.push(Route { peer: &route.peer, key_hex: &route.peer_ed25519_hex, key: key32(&route.peer_ed25519_hex)? });
    }
    let keys: Vec<[u8; 32]> = routes.iter().map(|r| r.key).collect();
    let domain = stops.reserve_domain(&cfg.poison_state_dir, client_key, &keys)?;
    // Refuse known local poison before any new network session.
    let mut refusal = None;
    routes.retain(|route| match domain.peer(&route.key).and_then(|p| p.clean_lease()) {
        Ok(lease) => {
            drop(lease);
            true
        }
        Err(error) => {
            refusal = Some(error);
            false
        }
    });
    if routes.is_empty() {
        return Err(refusal.unwrap_or_else(|| err!(EACCES, "L2_PEERS_EXHAUSTED")));
    }
    let id = Identity {
        cfg,
        cert,
        seed,
        holder,
        client_key,
        namespace: &target.key.namespace,
        deadline: Instant::now() + Duration::from_millis(cfg.total_timeout_ms),
    };
    // Verified plaintext already delivered; a fallback attempt re-derives the
    // same bytes from the same signed roots and skips them.
    let mut delivered = 0u64;
    let mut accept = accept;
    let mut forward = |skip: u64, bytes: &[u8], delivered: &mut u64| -> EnclaveResult<()> {
        let end = *delivered + bytes.len() as u64;
        if end > skip {
            let from = skip.saturating_sub(*delivered) as usize;
            accept(&bytes[from..])?;
        }
        *delivered = end;
        Ok(())
    };
    let (striped, suspect) = attempt(&id, &routes, tf, target, key, &domain, resume, &mut |b| forward(0, b, &mut delivered));
    let Err(error) = striped else { return Ok(()) };
    if !is_bao_failure(&error) {
        return Err(error);
    }
    // A Bao leaf can straddle segments served by different seeds, so a
    // striped Bao failure proves nothing about any one seed. Retry one seed
    // at a time: there every byte has one source and attribution is exact.
    let skip = delivered;
    let mut last = error;
    // The seed that served the last segment read goes first: if it is the
    // corrupt one it fails alone and is quarantined with exact evidence.
    let mut order: Vec<Route<'_>> = routes.clone();
    if let Some(suspect) = suspect.filter(|&s| s < order.len()) {
        let first = order.remove(suspect);
        order.insert(0, first);
    }
    for route in &order {
        if domain.peer(&route.key).and_then(|p| p.clean_lease()).is_err() {
            continue;
        }
        let mut seen = 0u64;
        match attempt(&id, std::slice::from_ref(route), tf, target, key, &domain, resume, &mut |b| forward(skip, b, &mut seen)).0 {
            Ok(()) => return Ok(()),
            Err(error) => last = error,
        }
    }
    Err(last)
}

fn is_bao_failure(error: &EnclaveError) -> bool {
    matches!(error.reason.as_str(), "BAO_SLICE_CORRUPT" | "BAO_KEY_INDEX_CORRUPT" | "BAO_KEY_INDEX_TRAILING")
}

/// One download over `routes`. A malformed reply names its seed exactly; a
/// Bao failure is attributed only when a single seed served every byte.
fn attempt(
    id: &Identity<'_>,
    routes: &[Route<'_>],
    tf: &TargetFile,
    target: &EncryptedTarget,
    key: &SecretKey32,
    domain: &crate::transport::quic_poison::PeerDomain,
    resume: Option<&std::path::Path>,
    accept: &mut dyn FnMut(&[u8]) -> EnclaveResult<()>,
) -> (EnclaveResult<()>, Option<usize>) {
    let lengths = EncryptedTarget::encoded_length(target.ciphertext_length).and_then(|c| Ok((c, EncryptedTarget::encoded_length(target.key_index_length)?)));
    let (cipher_len, key_len) = match lengths {
        Ok(lengths) => lengths,
        Err(error) => return (Err(error), None),
    };
    let open = |root: &str, total: u64| match resume {
        Some(dir) => crate::transport::resume::SegmentCache::open(dir, root, total).map(Some),
        None => Ok(None),
    };
    let caches = open(&target.ciphertext_bao_root, cipher_len).and_then(|c| Ok((c, open(&target.key_index_bao_root, key_len)?)));
    let (cipher_cache, key_cache) = match caches {
        Ok(caches) => caches,
        Err(error) => return (Err(error), None),
    };
    let initial = |cache: &Option<crate::transport::resume::SegmentCache>| cache.as_ref().map_or(0, |c| c.initial());
    let (cipher_initial, key_initial) = (initial(&cipher_cache), initial(&key_cache));
    let ciphertext = Stripe::new(&target.ciphertext_bao_root, cipher_len, routes.len(), cipher_initial);
    let records = Stripe::new(&target.key_index_bao_root, key_len, routes.len(), key_initial);
    let (result, cipher_last, key_last, cipher_cache, key_cache) = std::thread::scope(|scope| {
        for stripe in [&ciphertext, &records] {
            for (index, route) in routes.iter().enumerate() {
                let route = *route;
                scope.spawn(move || run_worker(id, route, index, stripe));
            }
        }
        let mut cipher_reader = StripeReader { stripe: &ciphertext, deadline: id.deadline, buffer: io::Cursor::new(vec![]), last: None, cache: cipher_cache };
        let mut key_reader = StripeReader { stripe: &records, deadline: id.deadline, buffer: io::Cursor::new(vec![]), last: None, cache: key_cache };
        let result = verify_encrypted_streams(tf, target, key, &mut cipher_reader, &mut key_reader, |b| accept(b));
        ciphertext.stop();
        records.stop();
        (result, cipher_reader.last, key_reader.last, cipher_reader.cache, key_reader.cache)
    });
    // A completed download needs no prefix. A Bao failure at or just after
    // the cache boundary may lie in cached bytes: discard, blame no seed.
    let near_boundary = |last: &Option<(usize, u64, Vec<u8>)>, initial: u64| {
        last.as_ref().is_some_and(|l| l.0 == CACHED || (initial > 0 && l.1 <= initial))
    };
    let tainted = result.as_ref().err().is_some_and(is_bao_failure)
        && (near_boundary(&cipher_last, cipher_initial) || near_boundary(&key_last, key_initial));
    if result.is_ok() || tainted {
        if let Some(cache) = cipher_cache { cache.discard(); }
        if let Some(cache) = key_cache { cache.discard(); }
    }
    if tainted {
        return (result, None);
    }
    let suspect = match result.as_ref().err().map(|e| e.reason.as_str()) {
        Some("BAO_KEY_INDEX_CORRUPT" | "BAO_KEY_INDEX_TRAILING") => key_last.as_ref().map(|l| l.0),
        _ => cipher_last.as_ref().map(|l| l.0),
    };
    if let Err(error) = &result {
        fn malformed(stripe: &Stripe) -> Option<(&Stripe, (usize, u64, Vec<u8>))> {
            stripe.state.lock().ok().and_then(|st| st.malformed.clone()).map(|m| (stripe, m))
        }
        let bao = || match error.reason.as_str() {
            "BAO_SLICE_CORRUPT" => cipher_last.clone().map(|l| (&ciphertext, l)),
            "BAO_KEY_INDEX_CORRUPT" | "BAO_KEY_INDEX_TRAILING" => key_last.clone().map(|l| (&records, l)),
            _ => None,
        };
        let seen = malformed(&ciphertext).or_else(|| malformed(&records)).or_else(|| if routes.len() == 1 { bao() } else { None });
        if let Some((stripe, (peer, index, bytes))) = seen {
            let exporter = stripe.state.lock().ok().and_then(|st| st.exporters.get(&peer).copied());
            if let (Some(route), Some(exporter)) = (routes.get(peer), exporter) {
                let recorded = domain.peer(&route.key).and_then(|p| p.record(id.holder, &stripe.root, index, &bytes, &exporter, now_ms).map(|_| ()).map_err(|failure| failure.into_enclave()));
                if let Err(failure) = recorded {
                    return (Err(failure), suspect);
                }
            }
        }
    }
    (result, suspect)
}
