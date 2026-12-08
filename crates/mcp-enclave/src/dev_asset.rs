//! L2 beta (B2): the development fleet's own asset-enrollment authority.
//!
//! At `L2` and above, real custody activates a YubiKey credential only under
//! a signed asset-enrollment policy (which pins the key model's AAGUID and the
//! attestation mode) and an independent inventory receipt over the exact
//! pending evidence (`ctap::asset_enrollment`). An installed deployment gets
//! both issuers from provisioning. The dev fleet with
//! `MCP_ENCLAVE_REAL_CUSTODY=1` acts as its own administrator, as it does for
//! the envelope policy (`dev_envelope`): two issuer keys in its private state
//! directory, a policy signed once the key's AAGUID is known (B1), and a
//! receipt signed after `vault enrollment-begin`. Custody's checks are
//! unchanged; all of it dies with the state directory.

use std::path::{Path, PathBuf};

use enclave_core::error::EnclaveResult;
use enclave_core::{err, fail};
use enclave_custody_vaultd::ctap::asset_enrollment::{
    AssetEnrollmentPolicy, AssetEnrollmentReceipt, AttestationMode, PendingAssetEnrollment,
    SignedAssetEnrollmentPolicy,
};

/// Policy issuer seed (hex, private).
pub const POLICY_KEY: &str = "asset-policy.key";
/// Policy issuer public key, `--asset-policy-key-file`.
pub const POLICY_PUB: &str = "asset-policy.pub";
/// Inventory issuer seed (hex, private).
pub const INVENTORY_KEY: &str = "asset-inventory.key";
/// Inventory issuer public key, `--asset-inventory-key-file`.
pub const INVENTORY_PUB: &str = "asset-inventory.pub";
/// Signed policy custody reads, `--asset-policy-file`.
pub const POLICY_FILE: &str = "asset-policy.json";
/// Last receipt generation issued (custody refuses a non-increasing one).
const GENERATION_FILE: &str = "asset-receipt.generation";
/// Host identity custody expects.
pub const HOST: &str = "dev-fleet-host";
/// Asset identity: the one YubiKey this fleet enrolls.
pub const ASSET: &str = "dev-yubikey-1";
/// Custodian identity: the operator at the console.
pub const CUSTODIAN: &str = "dev-operator";
/// Policy and receipt lifetime.
const LIFETIME_SECS: i64 = 30 * 24 * 3600;
/// Back-dating against small clock differences.
const SKEW_SECS: i64 = 60;
/// Reissue the policy once less than this remains.
const RENEW_SECS: i64 = 7 * 24 * 3600;

fn seed(state_dir: &Path, key: &str, public: &str) -> EnclaveResult<[u8; 32]> {
    let path = state_dir.join(key);
    if let Ok(text) = std::fs::read_to_string(&path) {
        return hex::decode(text.trim()).ok().and_then(|b| b.try_into().ok())
            .ok_or_else(|| err!(EINVAL, "DEV_ASSET_KEY"));
    }
    let seed = enclave_core::rng::bytes32();
    enclave_core::fsutil::write_private(&path, hex::encode(seed).as_bytes())?;
    let verifying = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    enclave_core::fsutil::write_private(&state_dir.join(public), hex::encode(verifying.to_bytes()).as_bytes())?;
    Ok(seed)
}

/// Create both issuer keys once per state directory.
pub fn ensure_keys(state_dir: &Path) -> EnclaveResult<()> {
    seed(state_dir, POLICY_KEY, POLICY_PUB)?;
    seed(state_dir, INVENTORY_KEY, INVENTORY_PUB)?;
    Ok(())
}

/// Custody arguments naming the dev issuers and identities.
pub fn custody_args(state_dir: &Path) -> Vec<String> {
    let p = |name: &str| state_dir.join(name).display().to_string();
    vec![
        "--asset-policy-file".into(), p(POLICY_FILE),
        "--asset-policy-key-file".into(), p(POLICY_PUB),
        "--asset-inventory-key-file".into(), p(INVENTORY_PUB),
        "--asset-host-id".into(), HOST.into(),
        "--asset-id".into(), ASSET.into(),
        "--asset-custodian-id".into(), CUSTODIAN.into(),
    ]
}

fn sign(seed: &[u8; 32], message: &[u8]) -> Vec<u8> {
    use ed25519_dalek::Signer;
    ed25519_dalek::SigningKey::from_bytes(seed).sign(message).to_bytes().to_vec()
}

/// Parse a 16-byte AAGUID from hex, with or without dashes.
pub fn parse_aaguid(text: &str) -> EnclaveResult<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    hex::decode(hex).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| err!(EINVAL, "AAGUID_FORMAT"))
}

/// Sign the asset-enrollment policy for the key model `aaguid` under the
/// basic attestation mode (the dev fleet has no enterprise attestation
/// identity). Each issue raises the revision. Returns the policy path.
pub fn issue_policy(state_dir: &Path, aaguid: [u8; 16], now: i64) -> EnclaveResult<PathBuf> {
    let path = state_dir.join(POLICY_FILE);
    let current = std::fs::read(&path).ok()
        .and_then(|b| serde_json::from_slice::<SignedAssetEnrollmentPolicy>(&b).ok());
    // An enrolled key's setup evidence is bound to the exact policy digest, so
    // a new policy strands every enrollment (custody refuses to restore it,
    // ASSET_SETUP_DISCLOSURE_BINDING). Reuse the policy while it still names
    // this key model and is not near expiry.
    if let Some(current) = &current {
        let p = &current.policy;
        if p.aaguid == aaguid && p.issued_unix <= now && p.expires_unix - now > RENEW_SECS {
            return Ok(path);
        }
    }
    let revision = current.map_or(1, |s| s.policy.revision + 1);
    write_policy(state_dir, aaguid, revision, now)
}

/// Sign and write the policy for `aaguid` at `revision`, issued at `now`.
fn write_policy(state_dir: &Path, aaguid: [u8; 16], revision: u64, now: i64) -> EnclaveResult<PathBuf> {
    let seed = seed(state_dir, POLICY_KEY, POLICY_PUB)?;
    let path = state_dir.join(POLICY_FILE);
    let policy = fixture_policy(aaguid, revision, now);
    let signature = sign(&seed, &policy.signing_message()?);
    let signed = SignedAssetEnrollmentPolicy { policy, signature };
    let public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    // Refuse to write anything custody would refuse.
    signed.verify(&public, HOST, ASSET, CUSTODIAN, revision, enclave_crypto::time::now_unix().max(now))?;
    let bytes = serde_json::to_vec_pretty(&signed).map_err(|e| err!(EIO, "DEV_ASSET_POLICY_ENCODE", "{e}"))?;
    enclave_core::fsutil::write_private(&path, &bytes)?;
    Ok(path)
}

/// Recover the exact policy an enrollment is bound to, from its digest (the
/// `policy_digest` of the pending evidence): the same fields re-sign to the
/// same digest, so search `revision` and issue times in `from..=to`. Writes
/// it as the current policy. Returns the issue time found.
pub fn restore_policy(state_dir: &Path, aaguid: [u8; 16], revision: u64, from: i64, to: i64, digest: [u8; 32]) -> EnclaveResult<i64> {
    use sha2::Digest;
    if to < from || to - from > 7 * 24 * 3600 {
        fail!(EINVAL, "DEV_ASSET_RESTORE_WINDOW");
    }
    for now in from..=to {
        let message = fixture_policy(aaguid, revision, now).signing_message()?;
        if <[u8; 32]>::from(sha2::Sha256::digest(&message)) == digest {
            write_policy(state_dir, aaguid, revision, now)?;
            return Ok(now);
        }
    }
    fail!(EINVAL, "DEV_ASSET_RESTORE_NOT_FOUND")
}

/// The fixture policy's fields for `aaguid`, `revision`, issued at `now`.
fn fixture_policy(aaguid: [u8; 16], revision: u64, now: i64) -> AssetEnrollmentPolicy {
    AssetEnrollmentPolicy {
        version: 1,
        revision,
        host_id: HOST.into(),
        asset_id: ASSET.into(),
        custodian_id: CUSTODIAN.into(),
        aaguid,
        mode: AttestationMode::BasicWithIndependentAsset,
        enterprise_leaf_sha256: None,
        rationale: "Development fleet: one operator-held YubiKey on this Mac (L2 beta)".into(),
        issued_unix: now - SKEW_SECS,
        expires_unix: now + LIFETIME_SECS,
    }
}

/// Countersign the exact pending evidence `vault enrollment-begin` wrote, as
/// the independent inventory issuer, and write the receipt to `output` (which
/// must not exist). The dev operator is the inventory: the key on the desk.
pub fn issue_receipt(state_dir: &Path, pending: &Path, output: &Path, now: i64) -> EnclaveResult<u64> {
    let seed = seed(state_dir, INVENTORY_KEY, INVENTORY_PUB)?;
    let bytes = std::fs::read(pending).map_err(|e| err!(EIO, "DEV_ASSET_PENDING_READ", "{e}"))?;
    let pending: PendingAssetEnrollment = serde_json::from_slice(&bytes)
        .map_err(|_| err!(EINVAL, "DEV_ASSET_PENDING_DECODE"))?;
    let generation_path = state_dir.join(GENERATION_FILE);
    let generation = std::fs::read_to_string(&generation_path).ok()
        .and_then(|t| t.trim().parse::<u64>().ok()).unwrap_or(0) + 1;
    // The receipt may not outlive, or predate, the signed policy it serves.
    let policy_bytes = std::fs::read(state_dir.join(POLICY_FILE)).map_err(|e| err!(EIO, "DEV_ASSET_POLICY_READ", "{e}"))?;
    let signed: SignedAssetEnrollmentPolicy = serde_json::from_slice(&policy_bytes).map_err(|_| err!(EINVAL, "DEV_ASSET_POLICY_DECODE"))?;
    let policy_public = ed25519_dalek::SigningKey::from_bytes(&self::seed(state_dir, POLICY_KEY, POLICY_PUB)?).verifying_key();
    let policy = signed.verify(&policy_public, HOST, ASSET, CUSTODIAN, signed.policy.revision, now)?;
    let mut receipt = AssetEnrollmentReceipt {
        version: 1,
        pending_sha256: pending.digest()?,
        generation,
        issued_unix: (now - SKEW_SECS).max(signed.policy.issued_unix),
        expires_unix: (now + LIFETIME_SECS).min(signed.policy.expires_unix),
        signature: Vec::new(),
    };
    receipt.signature = sign(&seed, &receipt.signing_message()?);
    // Refuse to write anything custody's activation would refuse.
    let inventory_public = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
    receipt.clone().activate(pending.clone(), &policy, &inventory_public, generation, now)?;
    if output.exists() {
        fail!(EINVAL, "DEV_ASSET_RECEIPT_EXISTS");
    }
    let encoded = serde_json::to_vec_pretty(&receipt).map_err(|e| err!(EIO, "DEV_ASSET_RECEIPT_ENCODE", "{e}"))?;
    enclave_core::fsutil::write_private(output, &encoded)?;
    enclave_core::fsutil::write_private(&generation_path, generation.to_string().as_bytes())?;
    // Under sudo, keep the builder's fixture directory the builder's.
    crate::fixture_models::hand_back(&generation_path)?;
    Ok(generation)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    fn dir() -> Dir {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("dev-asset-{:x}", enclave_core::rng::u64()));
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        Dir(path)
    }

    #[test]
    fn policy_verifies_under_the_custody_scope_and_revisions_rise() {
        let d = dir();
        ensure_keys(&d.0).unwrap();
        let aaguid = parse_aaguid("ee882879-721c-4913-9775-3dfcce97072a").unwrap();
        let now = 1_800_000_000;
        let read = || std::fs::read(d.0.join(POLICY_FILE)).unwrap();
        issue_policy(&d.0, aaguid, now).unwrap();
        let first = read();
        // A rebuild reuses the policy: enrollments are bound to its digest.
        issue_policy(&d.0, aaguid, now + 3600).unwrap();
        assert_eq!(read(), first, "a valid policy for the same model is reused");
        // Near expiry, it is reissued at a higher revision.
        issue_policy(&d.0, aaguid, now + LIFETIME_SECS - RENEW_SECS + 1).unwrap();
        let signed: SignedAssetEnrollmentPolicy = serde_json::from_slice(&read()).unwrap();
        assert_eq!(signed.policy.revision, 2);
        let now = now + LIFETIME_SECS - RENEW_SECS + 1;
        let public = hex::decode(std::fs::read_to_string(d.0.join(POLICY_PUB)).unwrap()).unwrap();
        let public = ed25519_dalek::VerifyingKey::from_bytes(&public.try_into().unwrap()).unwrap();
        let verified = signed.verify(&public, HOST, ASSET, CUSTODIAN, 2, now).unwrap();
        assert!(verified.check(&aaguid, now).is_ok());
        assert!(verified.check(&[0; 16], now).is_err(), "another key model is refused");
        assert!(signed.verify(&public, "other-host", ASSET, CUSTODIAN, 2, now).is_err());
    }

    #[test]
    fn another_key_model_gets_a_new_revision() {
        let d = dir();
        ensure_keys(&d.0).unwrap();
        let now = 1_800_000_000;
        issue_policy(&d.0, [1; 16], now).unwrap();
        issue_policy(&d.0, [2; 16], now).unwrap();
        let signed: SignedAssetEnrollmentPolicy =
            serde_json::from_slice(&std::fs::read(d.0.join(POLICY_FILE)).unwrap()).unwrap();
        assert_eq!((signed.policy.revision, signed.policy.aaguid), (2, [2; 16]));
    }

    #[test]
    fn restore_recovers_the_exact_policy_an_enrollment_is_bound_to() {
        use sha2::Digest;
        let d = dir();
        ensure_keys(&d.0).unwrap();
        let aaguid = [7; 16];
        let issued = 1_800_000_123;
        issue_policy(&d.0, aaguid, issued).unwrap();
        let original = std::fs::read(d.0.join(POLICY_FILE)).unwrap();
        let signed: SignedAssetEnrollmentPolicy = serde_json::from_slice(&original).unwrap();
        let digest: [u8; 32] = sha2::Sha256::digest(signed.policy.signing_message().unwrap()).into();
        // A later build replaced it.
        issue_policy(&d.0, [9; 16], issued + 500).unwrap();
        assert_ne!(std::fs::read(d.0.join(POLICY_FILE)).unwrap(), original);
        assert_eq!(restore_policy(&d.0, aaguid, 1, issued - 300, issued + 300, digest).unwrap(), issued);
        assert_eq!(std::fs::read(d.0.join(POLICY_FILE)).unwrap(), original, "byte-identical: same fields, deterministic signature");
        assert!(restore_policy(&d.0, aaguid, 1, issued + 1, issued + 300, digest).unwrap_err().is("DEV_ASSET_RESTORE_NOT_FOUND"));
    }

    #[test]
    fn custody_args_name_both_issuers_and_identities() {
        let args = custody_args(Path::new("/s"));
        assert_eq!(args.len(), 12);
        assert_eq!(args[1], "/s/asset-policy.json");
        assert_eq!(args[5], "/s/asset-inventory.pub");
        assert_eq!(&args[6..], ["--asset-host-id", HOST, "--asset-id", ASSET, "--asset-custodian-id", CUSTODIAN]);
    }

    #[test]
    fn aaguid_accepts_dashed_and_plain_hex_only() {
        assert_eq!(parse_aaguid("ee882879721c491397753dfcce97072a").unwrap()[0], 0xee);
        assert!(parse_aaguid("ee88").is_err());
        assert!(parse_aaguid("zz882879721c491397753dfcce97072a").is_err());
    }
}
