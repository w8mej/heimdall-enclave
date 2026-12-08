//! L2 beta (B7): the development fleet's own model seed.
//!
//! At `L2` a guarded model is never admitted from a local file
//! (`AUTHENTICATED_DOWNLOAD_REQUIRED`): CAS downloads it from an authenticated
//! peer over private QUIC with mTLS, under a capability from an independent
//! issuer, as namespace-keyed ciphertext whose key only custody unwraps
//! (FS-702 §4.2). An installed deployment gets the seed, issuer, CA and
//! namespace key from provisioning. The dev fleet at `L2` provides its own,
//! as it does for the envelope policy (`dev_envelope`): one seed process on
//! loopback running the production QUIC server and capability issuer
//! (`quic::serve`, `quic::serve_issuer_connection`), a private CA and node
//! identities in its state directory, and one `models` namespace key that
//! custody wraps (`WrapCasKey`). CAS's download path, its checks and the
//! runner's are unchanged. All of it dies with the state directory.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};
use enclave_crypto::biscuit_auth::{Algorithm, KeyPair, PrivateKey};
use enclave_crypto::namespace;
use enclave_core::secret::SecretKey32;
use serde_json::{json, Value};

/// Seed state, under the fleet's state directory.
pub const DIR: &str = "dev-seed";
/// The one namespace the dev fleet's models use.
pub const NAMESPACE: &str = "models";
/// The jurisdiction shard of the dev seed and its consumer.
pub const SHARD: &str = "EU";
/// The capability policy bundle digest both sides pin.
const POLICY: [u8; 32] = *b"depot-dev-fleet-l2-seed-policy1";
/// Membership trust domain for the seed's enterprise authority.
const TRUST_DOMAIN: &str = "dev-fleet.local";
/// Whole-artifact download bound in the distribution config (4 h, inside
/// the 8 h maximum). Two hours could not deliver LLaDA (5.1 GB, ~9.4 h from
/// one seed) even striped over four seeds (B7 smoke, 2026-11-22).
pub const TOTAL_TIMEOUT_MS: u64 = 14_400_000;
/// Membership lifetime (the 24 h maximum), back-dated a minute for clock
/// skew; the seed re-signs at each start.
const MEMBERSHIP_SECS: i64 = 24 * 3600;
/// Seeds the dev fleet runs, each with its own node identity, listener and
/// per-peer request budget. Downloads stripe across all of them: one seed
/// at the normative rate delivers ~160 KiB/s (FEATURE_SWARM_SECURITY_PROFILES
/// §11.8). On one Mac this stands in for separate seed hosts. Eight is the
/// striping maximum (`quic_striped::MAX_PEERS`): LLaDA then takes ~1.2 h.
pub const SEEDS: usize = 8;

fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join(DIR)
}

fn private_dir(path: &Path) -> EnclaveResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path).map_err(|e| err!(EIO, "DEV_SEED_DIR", "{e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| err!(EIO, "DEV_SEED_DIR", "{e}"))
}

fn public_file(path: &Path, bytes: &[u8]) -> EnclaveResult<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))
        .map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))
}

fn read32(path: &Path) -> EnclaveResult<[u8; 32]> {
    std::fs::read(path).ok().and_then(|b| b.try_into().ok())
        .ok_or_else(|| err!(EINVAL, "DEV_SEED_KEY", "{}", path.display()))
}

fn read(path: &Path) -> EnclaveResult<Vec<u8>> {
    std::fs::read(path).map_err(|e| err!(EIO, "DEV_SEED_READ", "{}: {e}", path.display()))
}

fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// A node certificate: Ed25519 key from `seed`, SPIFFE shard/node SAN, both
/// TLS usages, signed by the dev CA.
fn node_certificate(ca: &rcgen::Certificate, seed: &[u8; 32]) -> EnclaveResult<Vec<u8>> {
    // PKCS#8 v1 wrapping of a raw Ed25519 seed.
    let mut der = hex::decode("302e020100300506032b657004220420").map_err(|_| err!(EIO, "DEV_SEED_PKCS8"))?;
    der.extend_from_slice(seed);
    let mut p = rcgen::CertificateParams::new(vec!["localhost".into()]);
    p.alg = &rcgen::PKCS_ED25519;
    p.key_pair = Some(rcgen::KeyPair::from_der(&der).map_err(|e| err!(EIO, "DEV_SEED_CERT", "{e}"))?);
    p.subject_alt_names.push(rcgen::SanType::URI(format!(
        "spiffe://corporate.internal/shard/{SHARD}/node/{}",
        hex::encode(public_key(seed))
    )));
    p.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    rcgen::Certificate::from_params(p)
        .and_then(|c| c.serialize_der_with_signer(ca))
        .map_err(|e| err!(EIO, "DEV_SEED_CERT", "{e}"))
}

fn free_port() -> EnclaveResult<u16> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| err!(EIO, "DEV_SEED_PORT", "{e}"))?;
    Ok(listener.local_addr().map_err(|e| err!(EIO, "DEV_SEED_PORT", "{e}"))?.port())
}

/// Ports the seed listens on, chosen once per state directory.
#[derive(serde::Serialize, serde::Deserialize)]
struct Ports {
    quic: u16,
    issuer: u16,
    /// Listeners of seeds 1.. (`server-<n>.key`); seed 0 is `quic`.
    #[serde(default)]
    extra: Vec<u16>,
    /// Loopback address of seed `n` (empty: all on 127.0.0.1). The issuer
    /// listens on 127.0.0.1.
    #[serde(default)]
    hosts: Vec<std::net::Ipv4Addr>,
}

impl Ports {
    fn dev() -> EnclaveResult<Self> {
        Ok(Ports { quic: free_port()?, issuer: free_port()?, extra: (1..SEEDS).map(|_| free_port()).collect::<EnclaveResult<_>>()?, hosts: Vec::new() })
    }

    /// Installed fixture fleet (B8.2): the installed CAS sandbox allows
    /// egress only to port 443 (TCP and UDP) and 4433 (UDP), and CAS binds
    /// 4433 itself. The issuer (TCP) and seed 0 (UDP) share 127.0.0.1:443;
    /// seed `n` listens on 127.0.0.`n+1`:443 (a loopback alias).
    /// macOS reserves ports below 1024 on a specific address for root, so the
    /// fixture seeds run under sudo (`packaging/macos/fixture-seeds.sh`)
    /// rather than on a wildcard address that would face the network.
    fn fixture() -> Self {
        Ports {
            quic: FIXTURE_PORT,
            issuer: FIXTURE_PORT,
            extra: vec![FIXTURE_PORT; SEEDS - 1],
            hosts: (0..SEEDS as u8).map(|n| std::net::Ipv4Addr::new(127, 0, 0, n + 1)).collect(),
        }
    }

    /// Socket address of seed `n`.
    fn seed_addr(&self, n: usize, port: u16) -> std::net::SocketAddr {
        let host = self.hosts.get(n).copied().unwrap_or(std::net::Ipv4Addr::LOCALHOST);
        std::net::SocketAddr::from((host, port))
    }
}

/// Port of every fixture listener (see [`Ports::fixture`]).
pub const FIXTURE_PORT: u16 = 443;

/// Where CAS finds its seed client identity and keeps its poison state.
#[derive(Debug, Clone)]
pub struct Consumer {
    /// Client certificate (DER), owned by CAS or root, not writable by others.
    pub certificate: String,
    /// Client key seed, owned by CAS, mode 0600.
    pub key: String,
    /// CAS-writable directory for peer poison state.
    pub poison: String,
}

/// Create the CA, the client, issuer and SEEDS seed identities, the
/// capability issuer key and the ports, once per state directory. An older
/// state with fewer seeds gets fresh identities; streams, grants and poison
/// state are kept, and the distribution config is republished on start.
pub fn ensure(state_dir: &Path) -> EnclaveResult<()> {
    ensure_with(state_dir, Ports::dev)
}

/// [`ensure`] with the installed fixture fleet's fixed listeners.
pub fn ensure_fixture(state_dir: &Path) -> EnclaveResult<()> {
    ensure_with(state_dir, || Ok(Ports::fixture()))
}

fn ensure_with(state_dir: &Path, layout: impl FnOnce() -> EnclaveResult<Ports>) -> EnclaveResult<()> {
    let d = dir(state_dir);
    private_dir(&d)?;
    private_dir(&d.join("streams"))?;
    private_dir(&d.join("seed-poison"))?;
    private_dir(&d.join("client-poison"))?;
    if d.join("ports.json").exists() {
        if ports(&d)?.extra.len() + 1 >= SEEDS {
            return Ok(());
        }
        std::fs::remove_file(d.join("ports.json")).map_err(|e| err!(EIO, "DEV_SEED_PORTS", "{e}"))?;
    }
    let mut ca = rcgen::CertificateParams::new(vec!["dev-fleet-l2-ca".into()]);
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::Certificate::from_params(ca).map_err(|e| err!(EIO, "DEV_SEED_CA", "{e}"))?;
    replace_public(&d.join("ca.der"), &ca.serialize_der().map_err(|e| err!(EIO, "DEV_SEED_CA", "{e}"))?)?;
    let mut nodes = vec!["client".to_owned(), "issuer".to_owned(), "server".to_owned()];
    nodes.extend((1..SEEDS).map(|n| format!("server-{n}")));
    for node in &nodes {
        let seed = enclave_core::rng::bytes32();
        enclave_core::fsutil::write_private(&d.join(format!("{node}.key")), &seed)?;
        replace_public(&d.join(format!("{node}.der")), &node_certificate(&ca, &seed)?)?;
    }
    enclave_core::fsutil::write_private(&d.join("membership.key"), &enclave_core::rng::bytes32())?;
    let biscuit = KeyPair::new();
    enclave_core::fsutil::write_private(&d.join("capability.key"), &biscuit.private().to_bytes())?;
    replace_public(&d.join("capability.pub"), hex::encode(biscuit.public().to_bytes()).as_bytes())?;
    let ports = layout()?;
    if !d.join("grants.json").exists() {
        public_file(&d.join("grants.json"), b"[]")?;
    }
    public_file(&d.join("ports.json"), &serde_json::to_vec(&ports).map_err(|e| err!(EIO, "DEV_SEED_PORTS", "{e}"))?)
}

/// Write a public file, replacing an earlier one.
fn replace_public(path: &Path, bytes: &[u8]) -> EnclaveResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(err!(EIO, "DEV_SEED_FILE", "{e}")),
    }
    public_file(path, bytes)
}

/// Node key file of seed `n`.
fn seed_key(n: usize) -> String {
    if n == 0 { "server.key".into() } else { format!("server-{n}.key") }
}

/// (listener, node key seed) of every seed.
fn seeds(d: &Path) -> EnclaveResult<Vec<(std::net::SocketAddr, [u8; 32])>> {
    let ports = ports(d)?;
    std::iter::once(ports.quic).chain(ports.extra.iter().copied()).enumerate()
        .map(|(n, port)| Ok((ports.seed_addr(n, port), read32(&d.join(seed_key(n)))?)))
        .collect()
}

fn ports(d: &Path) -> EnclaveResult<Ports> {
    serde_json::from_slice(&read(&d.join("ports.json"))?).map_err(|_| err!(EINVAL, "DEV_SEED_PORTS"))
}

/// The signed distribution config's `l2` route to the dev seed, for CAS.
pub fn distribution_config(state_dir: &Path) -> EnclaveResult<Value> {
    let d = dir(state_dir);
    let path = |name: &str| d.join(name).display().to_string();
    distribution_config_for(state_dir, &Consumer { certificate: path("client.der"), key: path("client.key"), poison: path("client-poison") })
}

/// [`distribution_config`] for a consumer whose identity lives elsewhere
/// (an installed CAS).
pub fn distribution_config_for(state_dir: &Path, consumer: &Consumer) -> EnclaveResult<Value> {
    let d = dir(state_dir);
    let ports = ports(&d)?;
    let root = hex::encode(read(&d.join("ca.der"))?);
    let endpoint = |addr: std::net::SocketAddr, repository: &str| json!({
        "address": addr.to_string(),
        "server_name": "localhost",
        "repository": repository,
        "tls_roots_der": [root],
        "timeout_ms": 30_000,
    });
    let issuer_public = String::from_utf8(read(&d.join("capability.pub"))?).map_err(|_| err!(EINVAL, "DEV_SEED_KEY"))?;
    let additional: Vec<Value> = seeds(&d)?.into_iter().skip(1)
        .map(|(addr, seed)| json!({"peer": endpoint(addr, "dev-seed"), "peer_ed25519_hex": hex::encode(public_key(&seed))}))
        .collect();
    Ok(json!({
        "version": 1,
        "l1": null,
        "l2": {
            "peer": endpoint(ports.seed_addr(0, ports.quic), "dev-seed"),
            "issuer": endpoint(std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, ports.issuer)), "dev-issuer"),
            "client_certificate_der_path": consumer.certificate,
            "client_key_seed_path": consumer.key,
            "peer_ed25519_hex": hex::encode(public_key(&read32(&d.join("server.key"))?)),
            "issuer_public_key_hex": issuer_public.trim(),
            "policy_blake3": hex::encode(POLICY),
            "shard": SHARD,
            "poison_state_dir": consumer.poison,
            // `seed` (a local listener) is absent: the consumer serves
            // nothing, and the build's public-trust scan refuses any `"seed"`
            // key in a published trust file.
            "total_timeout_ms": TOTAL_TIMEOUT_MS,
            "enterprise_authority": null,
            "additional_peers": additional,
        },
    }))
}

/// Encrypt `plaintext` (whose BLAKE3 is `plain_root`) for the `models`
/// namespace under `dek`, Bao-encode the ciphertext and the key index into
/// the seed's streams, grant the consumer both roots, and return the signed
/// target's `encrypted_transport` value. Holds one leaf in memory at a time.
pub fn publish(
    state_dir: &Path,
    plaintext: &mut impl Read,
    length: u64,
    plain_root: &str,
    dek: &SecretKey32,
    wrapped: &namespace::WrappedNamespaceKey,
) -> EnclaveResult<Value> {
    let d = dir(state_dir);
    let root: [u8; 32] = hex::decode(plain_root).ok().and_then(|b| b.try_into().ok())
        .ok_or_else(|| err!(EINVAL, "DEV_SEED_ROOT"))?;
    if length == 0 {
        fail!(EINVAL, "DEV_SEED_EMPTY");
    }
    let leaves = length.div_ceil(namespace::PLAINTEXT_SIZE as u64);
    let tag = format!("{:016x}", enclave_core::rng::u64());
    let cipher_path = d.join(format!("cipher.{tag}.tmp"));
    let keys_path = d.join(format!("keys.{tag}.tmp"));
    let result = (|| {
        let create = |p: &Path| std::fs::OpenOptions::new().create_new(true).read(true).write(true).open(p)
            .map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"));
        let (cipher, keys) = (create(&cipher_path)?, create(&keys_path)?);
        {
            let mut cw = std::io::BufWriter::with_capacity(1 << 20, &cipher);
            let mut kw = std::io::BufWriter::with_capacity(1 << 16, &keys);
            let mut leaf = vec![0u8; namespace::PLAINTEXT_SIZE];
            for index in 0..leaves {
                let want = (length - index * namespace::PLAINTEXT_SIZE as u64).min(namespace::PLAINTEXT_SIZE as u64) as usize;
                plaintext.read_exact(&mut leaf[..want]).map_err(|e| err!(EIO, "DEV_SEED_READ", "{e}"))?;
                let (c, k) = namespace::encrypt_chunk(dek, &root, index, index + 1 == leaves, &leaf[..want])?;
                cw.write_all(&c).and_then(|()| kw.write_all(&k)).map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
            }
            cw.flush().and_then(|()| kw.flush()).map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
        }
        let mut extra = [0u8; 1];
        if plaintext.read(&mut extra).map_err(|e| err!(EIO, "DEV_SEED_READ", "{e}"))? != 0 {
            fail!(EINVAL, "DEV_SEED_LENGTH");
        }
        let encode = |data: &std::fs::File| -> EnclaveResult<String> {
            let staging = d.join(format!("stream.{tag}.tmp"));
            let out = std::fs::File::create(&staging).map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
            let root = enclave_swarm_syncd::bao::encode_bao_file(data, &out)?;
            out.sync_all().map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
            std::fs::rename(&staging, d.join("streams").join(format!("{root}.bao")))
                .map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?;
            Ok(root)
        };
        let cipher_len = cipher.metadata().map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?.len();
        let keys_len = keys.metadata().map_err(|e| err!(EIO, "DEV_SEED_WRITE", "{e}"))?.len();
        Ok((encode(&cipher)?, cipher_len, encode(&keys)?, keys_len))
    })();
    let _ = std::fs::remove_file(&cipher_path);
    let _ = std::fs::remove_file(&keys_path);
    let (cipher_root, cipher_len, key_root, keys_len) = result?;
    grant(&d, &[&cipher_root, &key_root])?;
    Ok(json!({
        "version": 1,
        "ciphertext_bao_root": cipher_root,
        "ciphertext_length": cipher_len,
        "key_index_bao_root": key_root,
        "key_index_length": keys_len,
        "key": wrapped,
    }))
}

/// Grant the dev consumer the exact encrypted roots (the issuer reads this
/// at every capability request).
fn grant(d: &Path, roots: &[&str]) -> EnclaveResult<()> {
    let path = d.join("grants.json");
    let mut grants: BTreeSet<String> = serde_json::from_slice(&read(&path)?).map_err(|_| err!(EINVAL, "DEV_SEED_GRANTS"))?;
    grants.extend(roots.iter().map(|r| (*r).to_owned()));
    let staging = d.join("grants.json.tmp");
    public_file(&staging, &serde_json::to_vec(&grants).map_err(|e| err!(EIO, "DEV_SEED_GRANTS", "{e}"))?)?;
    std::fs::rename(&staging, &path).map_err(|e| err!(EIO, "DEV_SEED_GRANTS", "{e}"))
}

fn issuer_policy(d: &Path, client: &str, servers: &[[u8; 32]]) -> EnclaveResult<enclave_swarm_syncd::transport::quic::IssuerPolicy> {
    let private = PrivateKey::from_bytes(&read(&d.join("capability.key"))?, Algorithm::Ed25519)
        .map_err(|_| err!(EINVAL, "DEV_SEED_KEY"))?;
    let roots: BTreeSet<String> = serde_json::from_slice(&read(&d.join("grants.json"))?).map_err(|_| err!(EINVAL, "DEV_SEED_GRANTS"))?;
    Ok(enclave_swarm_syncd::transport::quic::IssuerPolicy {
        signing_key: KeyPair::from(&private),
        policy: POLICY,
        grants: roots.into_iter().map(|root| (client.to_owned(), NAMESPACE.to_owned(), root)).collect(),
        servers: servers.iter().map(|server| (*server, SHARD.to_owned())).collect(),
    })
}

/// One bounded Bao segment of a granted stream, or `None`.
fn segment(streams: &Path, root: &str, index: u64) -> Option<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    use enclave_swarm_syncd::transport::quic::SEGMENT;
    if root.len() != 64 || !root.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return None;
    }
    let file = std::fs::File::open(streams.join(format!("{root}.bao"))).ok()?;
    let offset = index.checked_mul(SEGMENT as u64)?;
    let len = file.metadata().ok()?.len();
    if offset >= len {
        return None;
    }
    let mut buf = vec![0u8; (len - offset).min(SEGMENT as u64) as usize];
    file.read_exact_at(&mut buf, offset).ok()?;
    Some(buf)
}

/// The seed's membership authority: the dev consumer's node key (`client`,
/// hex) holds the `models` namespace, signed by the dev membership issuer.
fn membership(issuer: &SigningKey, client: &str, now: i64) -> EnclaveResult<Arc<enclave_core::enterprise_authority::EnterpriseAuthority>> {
    use enclave_core::enterprise_authority::{EnterpriseAuthority, EnterpriseMember, EnterprisePolicy, SignedEnterprisePolicy};
    let policy = SignedEnterprisePolicy::sign(EnterprisePolicy {
        version: 1, revision: 1, trust_domain: TRUST_DOMAIN.into(),
        issued_unix: now - 60, expires_unix: now - 60 + MEMBERSHIP_SECS,
        members: vec![EnterpriseMember {
            principal: format!("spiffe://{TRUST_DOMAIN}/engineer/dev-operator"),
            generation: 1, holder_public_keys: vec![client.to_owned()], namespaces: vec![NAMESPACE.into()],
        }],
    }, issuer)?;
    Ok(EnterpriseAuthority::ephemeral(issuer.verifying_key().to_bytes(), policy))
}

/// `mcp-enclave __dev-seed`: serve every seed and the issuer until killed.
pub fn serve(state_dir: &Path) -> EnclaveResult<()> {
    use enclave_core::profile::Profile;
    use enclave_swarm_syncd::governance::Shard;
    use enclave_swarm_syncd::seedgate::SeedGateFSM;
    use enclave_swarm_syncd::transport::{iroh::{L2CapabilityPolicy, L2SwarmNode}, quic, quic_seed};
    let d = std::fs::canonicalize(dir(state_dir)).map_err(|e| err!(EIO, "DEV_SEED_DIR", "{e}"))?;
    let ports = ports(&d)?;
    let seeds = seeds(&d)?;
    let ca = read(&d.join("ca.der"))?;
    let issuer_seed = read32(&d.join("issuer.key"))?;
    let client = hex::encode(public_key(&read32(&d.join("client.key"))?));
    let servers: Vec<[u8; 32]> = seeds.iter().map(|(_, seed)| public_key(seed)).collect();
    let biscuit_public = issuer_policy(&d, &client, &servers)?.signing_key.public();
    let membership_key = SigningKey::from_bytes(&read32(&d.join("membership.key"))?);
    // A seed serves only on AC power, unmetered and cool (seedgate); measure it.
    let conditions = quic_seed::observed_conditions()?;
    eprintln!("DEV_SEED_CONDITIONS {conditions:?}");
    let client_key: [u8; 32] = hex::decode(&client).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| err!(EINVAL, "DEV_SEED_KEY"))?;
    // Capability issuer: one TLS connection at a time, grants re-read each time.
    let listener = std::net::TcpListener::bind(("127.0.0.1", ports.issuer)).map_err(|e| err!(EIO, "DEV_SEED_ISSUER_BIND", "{e}"))?;
    let issuer_tls = quic::issuer_server_config(read(&d.join("issuer.der"))?, &issuer_seed, &[ca.clone()])?;
    let issuer_dir = d.clone();
    let issuer_client = client.clone();
    let issuer_servers = servers.clone();
    std::thread::Builder::new().name("dev-seed-issuer".into()).spawn(move || {
        for socket in listener.incoming().flatten() {
            let outcome = issuer_policy(&issuer_dir, &issuer_client, &issuer_servers)
                .and_then(|policy| quic::serve_issuer_connection(socket, issuer_tls.clone(), &policy));
            if let Err(e) = outcome {
                eprintln!("DEV_SEED_ISSUER_REFUSAL {e}");
            }
        }
    }).map_err(|e| err!(EIO, "DEV_SEED_THREAD", "{e}"))?;
    let streams = d.join("streams");
    let get: Arc<dyn Fn(&str, &str, u64) -> Option<Vec<u8>> + Send + Sync> =
        Arc::new(move |ns: &str, root: &str, index: u64| {
            let bytes = if ns == NAMESPACE { segment(&streams, root, index) } else { None };
            if bytes.is_none() {
                // Roots and indexes are public metadata; nothing secret here.
                eprintln!("DEV_SEED_SEGMENT_MISSING ns={ns} root={root} index={index}");
            }
            bytes
        });
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| err!(EIO, "DEV_SEED_RUNTIME", "{e}"))?;
    let (_stop, receiver) = tokio::sync::watch::channel(false);
    let mut listeners = Vec::new();
    for (n, (addr, seed)) in seeds.iter().enumerate() {
        // Each seed is its own node: identity, poison state and budget.
        let mut gate = SeedGateFSM::new(Profile::L2);
        gate.update(conditions.clone());
        let node = Arc::new(L2SwarmNode::new(
            SigningKey::from_bytes(seed), Shard::EU, gate,
            L2CapabilityPolicy::new(biscuit_public.clone(), POLICY)
                .with_enterprise_authority(membership(&membership_key, &client, enclave_crypto::time::now_unix())?),
        ));
        node.authorize_peer(&client);
        let poison = d.join("seed-poison").join(format!("seed-{n}"));
        private_dir(&poison)?;
        let authority = quic_seed::SeedPeerAuthority::from_trusted_peers(&poison.display().to_string(), public_key(seed), &[client_key])?;
        let cert_name = if n == 0 { "server.der".to_owned() } else { format!("server-{n}.der") };
        listeners.push((*addr, *seed, read(&d.join(cert_name))?, node, authority));
    }
    let ports_text: Vec<String> = seeds.iter().map(|(addr, _)| addr.to_string()).collect();
    eprintln!("DEV_SEED_READY seeds={} quic={} issuer=127.0.0.1:{}", seeds.len(), ports_text.join(","), ports.issuer);
    runtime.block_on(async move {
        let mut tasks = Vec::new();
        for (addr, seed, cert, node, authority) in listeners {
            let endpoint = quic::server_endpoint(addr, cert, &seed, &[ca.clone()])
                .map_err(|e| err!(EIO, "DEV_SEED_BIND", "{addr}: {e} (a fixture seed needs: sudo ifconfig lo0 alias {})", addr.ip()))?;
            let (get, receiver) = (get.clone(), receiver.clone());
            tasks.push(tokio::spawn(quic::serve(endpoint, node, Arc::new(SigningKey::from_bytes(&seed)), get, authority, receiver)));
        }
        for task in tasks {
            task.await.map_err(|e| err!(EIO, "DEV_SEED_TASK", "{e}"))??;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    fn state() -> Dir {
        let path = std::env::temp_dir().join(format!("dev-seed-{:x}", enclave_core::rng::u64()));
        private_dir(&path).unwrap();
        Dir(path)
    }

    #[test]
    fn membership_authorizes_only_the_consumer_for_models() {
        let issuer = SigningKey::from_bytes(&[3; 32]);
        let client = public_key(&[4; 32]);
        let now = 1_800_000_000;
        let authority = membership(&issuer, &hex::encode(client), now).unwrap();
        authority.authorize(&client, NAMESPACE, now).unwrap();
        authority.authorize(&client, NAMESPACE, now + MEMBERSHIP_SECS - 61).unwrap();
        assert!(authority.authorize(&client, "other", now).is_err());
        assert!(authority.authorize(&public_key(&[5; 32]), NAMESPACE, now).is_err());
    }

    #[test]
    fn distribution_config_parses_and_validates_as_an_l2_route() {
        let s = state();
        ensure(&s.0).unwrap();
        ensure(&s.0).unwrap(); // idempotent
        let bytes = serde_json::to_vec(&distribution_config(&s.0).unwrap()).unwrap();
        let parsed = enclave_swarm_syncd::transport::registry::DistributionConfig::parse(&bytes).unwrap();
        let l2 = parsed.l2.unwrap();
        assert_eq!(l2.shard, SHARD);
        assert!(l2.seed.is_none(), "the consumer never opens a listener");
        assert!(parsed.l1.is_none(), "no direct-origin route at L2");
    }

    #[test]
    fn published_ciphertext_decrypts_to_the_plaintext_under_its_signed_binding() {
        let s = state();
        ensure(&s.0).unwrap();
        let plain: Vec<u8> = (0..namespace::PLAINTEXT_SIZE * 2 + 99).map(|i| (i % 253) as u8).collect();
        let tf = enclave_crypto::tuf::target_file(&plain, None);
        let dek = SecretKey32::new([5; 32]);
        let wrapped = namespace::wrap(NAMESPACE, 1, 1, dek.expose(), &SecretKey32::new([6; 32])).unwrap();
        let value = publish(&s.0, &mut std::io::Cursor::new(&plain), plain.len() as u64, &tf.hashes["blake3"], &dek, &wrapped).unwrap();
        let mut signed = tf.clone();
        signed.custom = Some(json!({"encrypted_transport": value}));
        let target = enclave_swarm_syncd::transport::oblivious::EncryptedTarget::from_target(&signed, NAMESPACE).unwrap();
        let streams = dir(&s.0).join("streams");
        let cipher = std::fs::read(streams.join(format!("{}.bao", target.ciphertext_bao_root))).unwrap();
        let keys = std::fs::read(streams.join(format!("{}.bao", target.key_index_bao_root))).unwrap();
        let cipher = enclave_swarm_syncd::bao::verify_bao_stream(&target.ciphertext_bao_root, target.ciphertext_length, &cipher).unwrap().concat();
        let keys = enclave_swarm_syncd::bao::verify_bao_stream(&target.key_index_bao_root, target.key_index_length, &keys).unwrap().concat();
        let root: [u8; 32] = hex::decode(&tf.hashes["blake3"]).unwrap().try_into().unwrap();
        let leaves = plain.len().div_ceil(namespace::PLAINTEXT_SIZE);
        let mut out = Vec::new();
        for i in 0..leaves {
            let c = &cipher[i * namespace::LEAF_SIZE..cipher.len().min((i + 1) * namespace::LEAF_SIZE)];
            let k = &keys[i * namespace::KEY_RECORD_SIZE..(i + 1) * namespace::KEY_RECORD_SIZE];
            out.extend_from_slice(&namespace::decrypt_chunk(&dek, &root, i as u64, i + 1 == leaves, c, k).unwrap());
        }
        assert_eq!(out, plain);
        let grants: BTreeSet<String> = serde_json::from_slice(&std::fs::read(dir(&s.0).join("grants.json")).unwrap()).unwrap();
        assert!(grants.contains(&target.ciphertext_bao_root) && grants.contains(&target.key_index_bao_root));
        assert!(segment(&streams, &target.key_index_bao_root, 0).is_some());
        assert!(segment(&streams, "../etc/passwd", 0).is_none());
    }
}
