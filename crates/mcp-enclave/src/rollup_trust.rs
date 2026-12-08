//! Receiver rollup authority as a TUF target (F81, B8).
//!
//! The installed auditor (UID 705) refuses to start without
//! `enclave-rollup-trust-v1.json`, fetched through CAS. A production
//! distribution carries the operator's document in its externally signed
//! repository. A development fixture build publishes a fixture L2 anchor:
//! a freshly generated hybrid public key whose private half is never kept, so
//! no frame can verify against it. That is the honest state until a genuine
//! L2 issuer exists (`docs/remediation/f81-receiver-trust.md`).
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use enclave_core::{err, error::EnclaveResult};
use enclave_crypto::pqc::HybridSigningKey;
use enclave_zk_auditor::receiver_trust::{ReceiverTrust, MAX_TRUST_BYTES, TRUST_TARGET};

/// TUF `custom.media_type` of the receiver authority target. No profile or
/// classification keys: CAS `FetchTarget` refuses targets that carry them.
pub const MEDIA_TYPE: &str = "application/vnd.enclave.rollup-trust.v1+json";

/// A version-1 L2 anchor document for a fixture key with no retained signer.
pub fn fixture_document() -> Vec<u8> {
    let public = HybridSigningKey::generate().verifying_key().to_bytes();
    serde_json::to_vec(&serde_json::json!({
        "v": 1,
        "authority": {"kind": "l2_hybrid_anchor", "public_key_hex": hex::encode(public)},
    }))
    .expect("static JSON shape")
}

/// Open-or-create the fixture document at `out`, so rebuilds publish the same
/// anchor. An existing file must parse as a receiver authority. Returns the
/// bytes and whether they were created now.
pub fn fixture_anchor(out: &Path) -> EnclaveResult<(Vec<u8>, bool)> {
    match read_bounded(out) {
        Ok(bytes) => {
            ReceiverTrust::from_json(&bytes)?;
            Ok((bytes, false))
        }
        Err(e) if e.is("ROLLUP_TRUST_MISSING") => {
            let bytes = fixture_document();
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(out)
                .map_err(|e| err!(EIO, "ROLLUP_TRUST_WRITE", "{}: {e}", out.display()))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|e| err!(EIO, "ROLLUP_TRUST_WRITE", "{}: {e}", out.display()))?;
            Ok((bytes, true))
        }
        Err(e) => Err(e),
    }
}

/// Validate `document` as a receiver authority and sign it into `repo` as
/// [`TRUST_TARGET`]. Returns the new targets version.
pub fn publish(keys: &Path, repo: &Path, document: &Path) -> EnclaveResult<u64> {
    let bytes = read_bounded(document)?;
    ReceiverTrust::from_json(&bytes)?;
    let version = crate::ctl::tuf_sign(
        keys,
        repo,
        TRUST_TARGET,
        &bytes,
        Some(serde_json::json!({"media_type": MEDIA_TYPE})),
    )?;
    std::fs::write(repo.join(TRUST_TARGET), &bytes)
        .map_err(|e| err!(EIO, "ROLLUP_TRUST_WRITE", "{e}"))?;
    Ok(version)
}

fn read_bounded(path: &Path) -> EnclaveResult<Vec<u8>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(err!(EINVAL, "ROLLUP_TRUST_MISSING", "{}", path.display()))
        }
        Err(e) => return Err(err!(EIO, "ROLLUP_TRUST_READ", "{}: {e}", path.display())),
    };
    if !metadata.is_file() {
        return Err(err!(
            EINVAL,
            "ROLLUP_TRUST_READ",
            "{} is not a regular file",
            path.display()
        ));
    }
    if metadata.len() > MAX_TRUST_BYTES as u64 {
        return Err(err!(E2BIG, "ROLLUP_TRUST_BOUNDS"));
    }
    std::fs::read(path).map_err(|e| err!(EIO, "ROLLUP_TRUST_READ", "{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> std::path::PathBuf {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("rollup-trust-{:x}", enclave_core::rng::u64()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fixture_anchor_is_a_valid_l2_authority_and_reused_on_rebuild() {
        let dir = scratch();
        let out = dir.join("anchor.json");
        let (first, created) = fixture_anchor(&out).unwrap();
        assert!(created);
        assert!(first.len() <= MAX_TRUST_BYTES);
        ReceiverTrust::from_json(&first).unwrap();
        let (second, created) = fixture_anchor(&out).unwrap();
        assert!(!created, "an existing anchor is reused, not regenerated");
        assert_eq!(first, second);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fixture_anchor_refuses_a_corrupt_existing_document() {
        let dir = scratch();
        let out = dir.join("anchor.json");
        std::fs::write(
            &out,
            br#"{"v":1,"authority":{"kind":"l2_hybrid_anchor","public_key_hex":"00"}}"#,
        )
        .unwrap();
        assert!(fixture_anchor(&out).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn publish_signs_the_target_without_model_descriptor_keys() {
        let dir = scratch();
        let (keys, repo, doc) = (
            dir.join("keys.json"),
            dir.join("repo"),
            dir.join("anchor.json"),
        );
        crate::ctl::tuf_init(&keys, &repo).unwrap();
        fixture_anchor(&doc).unwrap();
        publish(&keys, &repo, &doc).unwrap();
        assert_eq!(
            std::fs::read(repo.join(TRUST_TARGET)).unwrap(),
            std::fs::read(&doc).unwrap()
        );
        let targets: serde_json::Value =
            serde_json::from_slice(&std::fs::read(repo.join("targets.json")).unwrap()).unwrap();
        let custom = &targets["signed"]["targets"][TRUST_TARGET]["custom"];
        assert_eq!(custom["media_type"], MEDIA_TYPE);
        for key in [
            "classification",
            "min_profile",
            "license_policy",
            "jurisdiction_shard",
            "companion_safety_layers",
            "encrypted_transport",
        ] {
            assert!(
                custom.get(key).is_none(),
                "{key} would make CAS FetchTarget refuse"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn publish_refuses_a_document_that_is_not_a_receiver_authority() {
        let dir = scratch();
        let (keys, repo, doc) = (
            dir.join("keys.json"),
            dir.join("repo"),
            dir.join("bad.json"),
        );
        crate::ctl::tuf_init(&keys, &repo).unwrap();
        std::fs::write(&doc, br#"{"v":2}"#).unwrap();
        assert!(publish(&keys, &repo, &doc).is_err());
        assert!(!repo.join(TRUST_TARGET).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
