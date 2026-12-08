//! Development OIDC authority for L2 `A4` (L2 beta B5, FS-703 §3.1).
//!
//! `A4` needs an out-of-band IdP step-up that custody does not control. In the
//! dev fleet this module stands in for the organization's IdP and for the
//! browser broker (`helpers/enclaveoidc`), speaking the broker's wire protocol
//! (`enclave.oidc-step-up.v1`) so custody uses its unchanged production path,
//! `NativeIntentOidcProvider`:
//!
//! - The authority runs as its own process (`enclave-dev-oidc`, signed and
//!   pinned as `com.enterprise.enclave.oidc-broker`) and keeps its Ed25519
//!   signing key and passphrase verifier in its own directory. Custody never
//!   reads them.
//! - Custody learns the authority only from the TUF target
//!   `custody-oidc-authority-v1.json` (issuer, audience, subject hash, public
//!   key), which the dev fleet publishes from the public key alone.
//! - Each request is a fresh sign-in: the operator types the authority's
//!   passphrase at its own terminal within the 10 s ceremony. The token carries
//!   custody's nonce (bound to the exact intent and boot) and `auth_time` = now.
//!
//! Limits (development only): the authority runs at the operator's UID, as
//! the rest of the same-UID dev fleet does, so it is process- and key-separate
//! from custody but not UID-separate. It is no IdP enrollment and never
//! qualifies a deployment; a selected deployment refuses it.
use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Authority directory under the dev fleet state directory.
pub const DIR: &str = "dev-oidc";
/// Code-signing identifier custody pins for the broker boundary.
pub const IDENTIFIER: &str = "com.enterprise.enclave.oidc-broker";
/// Root-owned session record custody reads (`--oidc-broker-config`). Distinct
/// from the production `oidc-broker-identity.json`.
pub const IDENTITY_PATH: &str =
    "/Library/Application Support/EnterpriseEnclave/dev-oidc-broker-identity.json";
/// Issuer custody expects (`https://` is required; `.invalid` never resolves).
pub const ISSUER: &str = "https://dev-oidc.depot.invalid";
/// Audience custody expects.
pub const AUDIENCE: &str = "depot-custody-dev";
/// The one operator principal.
pub const SUBJECT: &str = "dev-operator";
/// Wire protocol shared with `helpers/enclaveoidc`.
pub const PROTOCOL: &str = "enclave.oidc-step-up.v1";
/// Broker socket inside the authority directory.
pub const SOCKET: &str = "broker.sock";

const KEY_FILE: &str = "signing.key";
const PUBLIC_FILE: &str = "public.hex";
const VERIFIER_FILE: &str = "passphrase.json";
const AUTHORITY_LIFETIME_S: i64 = 30 * 86_400;
/// Republish the authority target once less than this remains.
const AUTHORITY_RENEW_S: i64 = 7 * 86_400;
const TOKEN_LIFETIME_S: i64 = 60;
const PBKDF2_ITERATIONS: u32 = 600_000;
/// Shortest accepted passphrase.
pub const MIN_PASSPHRASE: usize = 8;
use enclave_custody_vaultd::ceremony::OIDC_STEP_UP_BUDGET_NS;

/// Custody's `Authority` document (`oidc_acquisition.rs`), field for field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authority {
    v: u8,
    issuer: String,
    audience: String,
    subject_sha256: String,
    ed25519_public_keys: Vec<String>,
    not_before_unix: i64,
    expires_unix: i64,
}

/// Custody's broker request, field for field.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepUpRequest {
    /// Always [`PROTOCOL`].
    pub protocol: String,
    /// Custody's nonce, bound to the intent, boot and ceremony start.
    pub nonce: String,
    /// Hex digest of the intent's canonical form.
    pub d_jcs: String,
    /// Boot epoch of the intent.
    pub boot_epoch_id: String,
    /// Ceremony start (boot clock).
    pub t_start_ns: u64,
    /// Ceremony deadline (boot clock), at most 10 s after the start.
    pub deadline_ns: u64,
    /// Console UID custody admitted.
    pub console_uid: u32,
    /// Audit session custody admitted.
    pub audit_session_id: u32,
    /// Always 0: a fresh sign-in.
    pub max_age_s: u8,
    /// Issuer from the TUF authority target.
    pub issuer: String,
    /// Audience from the TUF authority target.
    pub audience: String,
}

/// Reply body custody decodes.
#[derive(Debug, Serialize)]
pub struct StepUpResponse {
    /// Always [`PROTOCOL`].
    pub protocol: String,
    /// The request's nonce, echoed.
    pub nonce: String,
    /// Compact JWS ID token.
    pub token: serde_bytes::ByteBuf,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Verifier {
    salt: String,
    iterations: u32,
    hash: String,
}

/// Same derivation as custody's `subject_hash`.
pub fn subject_hash(issuer: &str, subject: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"depot-OIDC-Subject-v1\0");
    hash.update(issuer.as_bytes());
    hash.update([0]);
    hash.update(subject.as_bytes());
    hex::encode(hash.finalize())
}

/// The authority directory of a dev fleet.
pub fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join(DIR)
}

/// Create the authority: signing key, passphrase verifier, public key.
pub fn init(dir: &Path, passphrase: &str) -> EnclaveResult<()> {
    if dir.join(KEY_FILE).exists() {
        fail!(EALREADY, "DEV_OIDC_EXISTS");
    }
    if passphrase.chars().count() < MIN_PASSPHRASE {
        fail!(EINVAL, "DEV_OIDC_PASSPHRASE_SHORT");
    }
    let seed = enclave_core::rng::bytes32();
    let salt = enclave_core::rng::bytes32();
    let mut hash = [0u8; 32];
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, iterations(), &salt, passphrase.as_bytes(), &mut hash);
    let verifier = Verifier { salt: hex::encode(salt), iterations: PBKDF2_ITERATIONS, hash: hex::encode(hash) };
    let verifier = serde_json::to_vec(&verifier).map_err(|e| err!(EIO, "DEV_OIDC_ENCODE", "{e}"))?;
    enclave_core::fsutil::private_dir(dir)?;
    enclave_core::fsutil::write_private(&dir.join(VERIFIER_FILE), &verifier)?;
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    enclave_core::fsutil::write_private(&dir.join(PUBLIC_FILE), hex::encode(public.as_bytes()).as_bytes())?;
    enclave_core::fsutil::write_private(&dir.join(KEY_FILE), hex::encode(seed).as_bytes())
}

fn iterations() -> std::num::NonZeroU32 {
    std::num::NonZeroU32::new(PBKDF2_ITERATIONS).unwrap_or(std::num::NonZeroU32::MIN)
}

/// Check the operator's passphrase against the stored verifier.
pub fn check_passphrase(dir: &Path, passphrase: &str) -> EnclaveResult<()> {
    let raw = std::fs::read(dir.join(VERIFIER_FILE)).map_err(|_| err!(EINVAL, "DEV_OIDC_UNINITIALIZED"))?;
    let v: Verifier = serde_json::from_slice(&raw).map_err(|_| err!(EINVAL, "DEV_OIDC_VERIFIER"))?;
    let salt = hex::decode(&v.salt).map_err(|_| err!(EINVAL, "DEV_OIDC_VERIFIER"))?;
    let hash = hex::decode(&v.hash).map_err(|_| err!(EINVAL, "DEV_OIDC_VERIFIER"))?;
    let rounds = std::num::NonZeroU32::new(v.iterations).ok_or_else(|| err!(EINVAL, "DEV_OIDC_VERIFIER"))?;
    ring::pbkdf2::verify(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, &salt, passphrase.as_bytes(), &hash)
        .map_err(|_| err!(EACCES, "DEV_OIDC_PASSPHRASE_REFUSED"))
}

fn read_hex32(path: &Path, reason: &'static str) -> EnclaveResult<[u8; 32]> {
    let text = std::fs::read_to_string(path).map_err(|_| err!(EINVAL, reason))?;
    hex::decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| err!(EINVAL, reason))
}

/// The signing key (authority process only).
pub fn signing_key(dir: &Path) -> EnclaveResult<ed25519_dalek::SigningKey> {
    Ok(ed25519_dalek::SigningKey::from_bytes(&read_hex32(&dir.join(KEY_FILE), "DEV_OIDC_KEY")?))
}

/// The authority document for public key `public`, valid from `now`.
pub fn authority(public: &[u8; 32], now: i64) -> Authority {
    Authority {
        v: 1,
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        subject_sha256: subject_hash(ISSUER, SUBJECT),
        ed25519_public_keys: vec![hex::encode(public)],
        not_before_unix: now - 60,
        expires_unix: now + AUTHORITY_LIFETIME_S,
    }
}

/// Publish the authority target into the dev TUF repository when the
/// authority exists and the published document is missing, names another key
/// or is close to expiry. Reads only the public key. Returns whether the
/// authority exists.
pub fn ensure_published(state_dir: &Path) -> EnclaveResult<bool> {
    publish_authority(&dir(state_dir), &state_dir.join("tuf/keys.json"), &state_dir.join("tuf/repo"))
}

/// Publish the authority target of the authority in `oidc_dir` into
/// `repo_dir` (signed with `keys_file`) when it is missing, names another key
/// or is close to expiry. Reads only the public key. Returns whether the
/// authority exists. The installed fixture build uses this too (B8.2).
pub fn publish_authority(oidc_dir: &Path, keys_file: &Path, repo_dir: &Path) -> EnclaveResult<bool> {
    let public_path = oidc_dir.join(PUBLIC_FILE);
    if !public_path.exists() {
        return Ok(false);
    }
    let public = read_hex32(&public_path, "DEV_OIDC_PUBLIC")?;
    let now = enclave_crypto::time::now_unix();
    let name = enclave_core::custody_metadata::CustodyTarget::OidcAuthority.target_name();
    let target = repo_dir.join(name);
    let current = std::fs::read(&target).ok().and_then(|raw| serde_json::from_slice::<Authority>(&raw).ok());
    let fresh = current.is_some_and(|doc| {
        doc.ed25519_public_keys == [hex::encode(public)] && doc.expires_unix - now > AUTHORITY_RENEW_S
    });
    if fresh {
        return Ok(true);
    }
    let bytes = serde_json::to_vec(&authority(&public, now)).map_err(|e| err!(EIO, "DEV_OIDC_ENCODE", "{e}"))?;
    let mut repo = crate::devtuf::DevRepo::open_with_keys(keys_file, repo_dir)?;
    repo.add_target(name, &bytes, serde_json::json!({"media_type": "application/json"}))?;
    enclave_core::fsutil::write_private(&target, &bytes)?;
    Ok(true)
}

/// Mint the step-up ID token for `nonce`, authenticated at `now`.
pub fn mint(key: &ed25519_dalek::SigningKey, nonce: &str, now: i64) -> EnclaveResult<String> {
    use ed25519_dalek::Signer;
    let header = enclave_crypto::b64::enc(br#"{"alg":"EdDSA","typ":"JWT"}"#);
    let claims = serde_json::json!({"iss": ISSUER, "sub": SUBJECT, "aud": AUDIENCE,
        "iat": now, "auth_time": now, "exp": now + TOKEN_LIFETIME_S, "nonce": nonce});
    let claims = serde_json::to_vec(&claims).map_err(|e| err!(EIO, "DEV_OIDC_ENCODE", "{e}"))?;
    let input = format!("{header}.{}", enclave_crypto::b64::enc(&claims));
    let signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", enclave_crypto::b64::enc(&signature.to_bytes())))
}

/// Refuse anything but custody's exact request for this session and authority.
pub fn check_request(req: &StepUpRequest, session: (u32, u32), now_ns: u64) -> EnclaveResult<()> {
    let hex64 = req.d_jcs.len() == 64 && req.d_jcs.bytes().all(|b| b.is_ascii_hexdigit());
    if req.protocol != PROTOCOL || req.issuer != ISSUER || req.audience != AUDIENCE || req.max_age_s != 0 || !hex64 {
        fail!(EACCES, "DEV_OIDC_REQUEST");
    }
    if req.nonce.is_empty() || req.nonce.len() > 256 || req.boot_epoch_id.is_empty() {
        fail!(EACCES, "DEV_OIDC_REQUEST");
    }
    if (req.console_uid, req.audit_session_id) != session {
        fail!(EACCES, "DEV_OIDC_SESSION");
    }
    if req.deadline_ns <= req.t_start_ns || req.deadline_ns - req.t_start_ns > OIDC_STEP_UP_BUDGET_NS || now_ns >= req.deadline_ns {
        fail!(ETIMEDOUT, "DEV_OIDC_DEADLINE");
    }
    Ok(())
}

/// The root-owned session record custody admits (compact, sorted keys).
pub fn identity_json(socket: &Path, session: (u32, u32), expires_unix: i64) -> EnclaveResult<Vec<u8>> {
    let socket = socket.to_str().ok_or_else(|| err!(EINVAL, "DEV_OIDC_SOCKET_PATH"))?;
    enclave_core::jcs::to_jcs_bytes(&serde_json::json!({"v": 1, "socket": socket, "identifier": IDENTIFIER,
        "console_uid": session.0, "audit_session_id": session.1, "expires_unix": expires_unix}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclave_core::profile::{ActionClass, Profile};
    use enclave_custody_vaultd::intent::IntentPayloadV1;
    use enclave_custody_vaultd::oidc_acquisition::BoundOidcStepUp;

    fn tmp() -> PathBuf {
        std::env::temp_dir().join(format!("mc-dev-oidc-{:x}", enclave_core::rng::u64()))
    }

    fn intent(now: i64) -> IntentPayloadV1 {
        IntentPayloadV1 {
            v: 1, schema_version: Some("enclave.intent.v1".into()), action_class: ActionClass::A4,
            profile: Profile::L2, data_class: None,
            spiffe_id: "spiffe://corporate.internal/enclave/uid/704".into(),
            tool_name: "mcp://custody/provision".into(), target_namespace: Some("dev".into()),
            human_summary_trusted: None, row_count_bound: Some(1), arguments_jcs_sha256: Some("aa".repeat(32)),
            canonical_arguments_blake3: "bb".repeat(32), model_blake3: None, policy_blake3: "cc".repeat(32),
            qif_millibits_delta: Some(0), custody_grant: None,
            boot_epoch_id: enclave_core::seq::new_boot_epoch_id(), rpc_seq_u64: 1, ts_utc_ms: now as u64 * 1000,
            required_factors: enclave_custody_vaultd::factors::required_factors(Profile::L2, ActionClass::A4, false)
                .into_iter().collect(),
            user_turn: None,
        }
    }

    #[test]
    fn minted_token_passes_custodys_bound_verification_and_only_for_its_nonce() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
        let now = enclave_crypto::time::now_unix();
        let doc = serde_json::to_vec(&authority(key.verifying_key().as_bytes(), now)).unwrap();
        let intent = intent(now);
        let bound = |token: String, nonce: &str| BoundOidcStepUp::from_signed_fixture(&doc,
            enclave_core::secret::SecretBytes::new(token.into_bytes()), nonce.into(), &intent, 1, 2, now).unwrap();
        let subject = bound(mint(&key, "n-1", now).unwrap(), "n-1").verify_once(&intent, now, 1).unwrap();
        assert_eq!((subject.iss.as_str(), subject.sub.as_str()), (ISSUER, SUBJECT));
        let replay = bound(mint(&key, "n-1", now).unwrap(), "n-2").verify_once(&intent, now, 1);
        assert!(replay.unwrap_err().is("OIDC_NONCE_MISMATCH"));
        let other = ed25519_dalek::SigningKey::from_bytes(&[8; 32]);
        let forged = bound(mint(&other, "n-1", now).unwrap(), "n-1").verify_once(&intent, now, 1);
        assert!(forged.unwrap_err().is("OIDC_SIGNATURE_INVALID"));
        // A sign-in older than custody's request is not fresh.
        let stale = BoundOidcStepUp::from_signed_fixture(&doc, enclave_core::secret::SecretBytes::new(
            mint(&key, "n-1", now - 5).unwrap().into_bytes()), "n-1".into(), &intent, 1, 2, now).unwrap();
        assert!(stale.verify_once(&intent, now, 1).unwrap_err().is("OIDC_FRESH_AUTH_REQUIRED"));
    }

    #[test]
    fn passphrase_gate_and_single_initialization() {
        let d = tmp();
        assert!(init(&d, "short").unwrap_err().is("DEV_OIDC_PASSPHRASE_SHORT"));
        init(&d, "correct horse").unwrap();
        assert!(init(&d, "correct horse").unwrap_err().is("DEV_OIDC_EXISTS"));
        check_passphrase(&d, "correct horse").unwrap();
        assert!(check_passphrase(&d, "correct hors").unwrap_err().is("DEV_OIDC_PASSPHRASE_REFUSED"));
        let key = signing_key(&d).unwrap();
        assert_eq!(read_hex32(&d.join(PUBLIC_FILE), "x").unwrap(), *key.verifying_key().as_bytes());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn requests_outside_the_session_authority_or_deadline_refuse() {
        let ok = StepUpRequest { protocol: PROTOCOL.into(), nonce: "n".into(), d_jcs: "ab".repeat(32),
            boot_epoch_id: "b".into(), t_start_ns: 100, deadline_ns: 100 + OIDC_STEP_UP_BUDGET_NS,
            console_uid: 501, audit_session_id: 7, max_age_s: 0, issuer: ISSUER.into(), audience: AUDIENCE.into() };
        check_request(&ok, (501, 7), 200).unwrap();
        assert!(check_request(&ok, (501, 8), 200).unwrap_err().is("DEV_OIDC_SESSION"));
        assert!(check_request(&ok, (501, 7), ok.deadline_ns).unwrap_err().is("DEV_OIDC_DEADLINE"));
        let long = StepUpRequest { deadline_ns: ok.deadline_ns + 1, ..ok.clone() };
        assert!(check_request(&long, (501, 7), 200).unwrap_err().is("DEV_OIDC_DEADLINE"));
        for bad in [StepUpRequest { issuer: "https://other".into(), ..ok.clone() },
            StepUpRequest { max_age_s: 1, ..ok.clone() }, StepUpRequest { d_jcs: "zz".into(), ..ok.clone() }] {
            assert!(check_request(&bad, (501, 7), 200).unwrap_err().is("DEV_OIDC_REQUEST"));
        }
    }

    /// Custody's private wire structs (`oidc_acquisition.rs`), mirrored.
    #[test]
    fn wire_format_matches_custodys_request_and_reply() {
        #[derive(Serialize)]
        struct CustodyRequest<'a> { protocol: &'static str, nonce: &'a str, d_jcs: String,
            boot_epoch_id: &'a str, t_start_ns: u64, deadline_ns: u64,
            console_uid: u32, audit_session_id: u32, max_age_s: u8, issuer: &'a str, audience: &'a str }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct CustodyResponse { protocol: String, nonce: String, token: serde_bytes::ByteBuf }
        let sent = CustodyRequest { protocol: PROTOCOL, nonce: "n", d_jcs: "ab".repeat(32), boot_epoch_id: "b",
            t_start_ns: 1, deadline_ns: 2, console_uid: 501, audit_session_id: 7, max_age_s: 0,
            issuer: ISSUER, audience: AUDIENCE };
        let mut raw = Vec::new();
        ciborium::into_writer(&sent, &mut raw).unwrap();
        let got: StepUpRequest = ciborium::from_reader(raw.as_slice()).unwrap();
        assert_eq!((got.nonce.as_str(), got.audit_session_id, got.issuer.as_str()), ("n", 7, ISSUER));
        let reply = enclave_core::ipc::Reply::Ok(StepUpResponse { protocol: PROTOCOL.into(), nonce: "n".into(),
            token: serde_bytes::ByteBuf::from(b"a.b.c".to_vec()) });
        let mut raw = Vec::new();
        ciborium::into_writer(&reply, &mut raw).unwrap();
        let decoded: enclave_core::ipc::Reply<CustodyResponse> = ciborium::from_reader(raw.as_slice()).unwrap();
        let enclave_core::ipc::Reply::Ok(body) = decoded else { panic!("reply") };
        assert_eq!((body.protocol.as_str(), body.nonce.as_str(), body.token.as_slice()), (PROTOCOL, "n", &b"a.b.c"[..]));
    }

    #[test]
    fn identity_record_is_compact_sorted_json() {
        let raw = identity_json(Path::new("/s/broker.sock"), (501, 7), 99).unwrap();
        assert_eq!(String::from_utf8(raw).unwrap(), "{\"audit_session_id\":7,\"console_uid\":501,\
\"expires_unix\":99,\"identifier\":\"com.enterprise.enclave.oidc-broker\",\"socket\":\"/s/broker.sock\",\"v\":1}");
    }
}
