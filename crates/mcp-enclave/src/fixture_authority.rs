//! Fixture custody and enterprise authority for an installed `L2` fleet (B8).
//!
//! Installed custody at `L2` serves only with administrator-provisioned
//! authority: a protected custody manifest (asset-enrollment policy issuer,
//! inventory issuer, envelope-policy issuer and scope), the signed TUF
//! targets it fetches through CAS (`fido-mds-allowlist.json`,
//! `custody-envelope-policy-v1.json`) and, to release namespace keys, an
//! enterprise membership authority that both custody and CAS pin.
//!
//! A production distribution carries the organization's. A development
//! fixture build (`depot_DEVELOPMENT_TUF=1`) acts as its own administrator,
//! exactly like the development fleet (`dev_envelope`, `dev_asset`,
//! `dev_enterprise`), with every issuer key kept in the builder's private
//! directory. Custody's checks are unchanged. The distribution is marked
//! `FIXTURE-AUTHORITIES.txt` and installs only with
//! `--allow-fixture-authorities`.
//!
//! Staged layout (`stage`), installed by `install.sh`:
//!
//! * `custody-authority/`: `manifest.json` and its four public files, for
//!   `<support>/custody-authority` (root-owned, 0644).
//! * `enterprise-authority/`: issuer public key and signed policy, for
//!   `<support>/enterprise-authority` (root-owned, 0644).
//! * `cas-enterprise/holder.key`: CAS's membership proof seed, for UID 702's
//!   state directory (0600). It is a fixture member key, not an issuer key.
//! * The OIDC authority target (`custody-oidc-authority-v1.json`) when the
//!   fixture IdP exists in `<authority>/dev-oidc` (B8.2, `dev_oidc`).
//! * `cas-l2/client.der`, `cas-l2/client.key`: CAS's seed client identity
//!   (`fixture_models`), for UID 702's state directory, when the fixture
//!   runs model seeds.
use std::path::{Path, PathBuf};

use enclave_core::error::EnclaveResult;
use enclave_core::profile::Profile;
use enclave_core::{err, fail};

/// Installed directory of the custody manifest and its public files.
pub const CUSTODY_AUTHORITY_DIR: &str = "custody-authority";
/// Installed directory of the enterprise issuer key and policy.
pub const ENTERPRISE_AUTHORITY_DIR: &str = "enterprise-authority";
/// Staged directory of CAS's membership proof seed.
pub const CAS_ENTERPRISE_DIR: &str = "cas-enterprise";
/// Custody manifest file name.
pub const MANIFEST: &str = "manifest.json";

/// What `prepare` produced.
#[derive(Debug, serde::Serialize)]
pub struct FixtureAuthority {
    /// Model AAGUID the asset policy admits.
    pub aaguid: String,
    /// TUF targets version after publishing.
    pub targets_version: u64,
    /// Staging directory for the installer.
    pub stage: PathBuf,
}

/// Inputs of [`prepare`].
#[derive(Debug)]
pub struct FixtureInputs<'a> {
    /// Builder-private directory holding every fixture issuer key.
    pub authority_dir: &'a Path,
    /// TUF signing keys of the fixture repository.
    pub keys_file: &'a Path,
    /// The distribution's TUF repository.
    pub repo_dir: &'a Path,
    /// Repository checkout (for `packaging/fido-mds/yubico.json`).
    pub input_root: &'a Path,
    /// The enrolled key model.
    pub aaguid: [u8; 16],
    /// Distribution profile.
    pub profile: Profile,
    /// Installed support directory the manifest names.
    pub support_root: &'a Path,
    /// Output staging directory (created; must not exist).
    pub stage: &'a Path,
}

/// Generate or reuse every fixture issuer, sign and publish the custody
/// targets, and stage the installed files.
pub fn prepare(inputs: &FixtureInputs<'_>) -> EnclaveResult<FixtureAuthority> {
    if inputs.profile != Profile::L2 {
        fail!(EINVAL, "FIXTURE_AUTHORITY_PROFILE", "only an L2 distribution provisions custody authority");
    }
    if inputs.stage.exists() {
        fail!(EINVAL, "FIXTURE_AUTHORITY_STAGE_EXISTS", "{}", inputs.stage.display());
    }
    std::fs::create_dir_all(inputs.authority_dir)
        .map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_DIR", "{e}"))?;
    let now = enclave_crypto::time::now_unix();
    let dir = inputs.authority_dir;
    // Custody's TUF inputs, through CAS.
    crate::ctl::tuf_publish_fido_mds(inputs.keys_file, inputs.repo_dir, inputs.input_root)?;
    crate::dev_envelope::publish(dir, inputs.keys_file, inputs.repo_dir, inputs.profile)?;
    // Asset enrollment issuers and the policy for this key model.
    crate::dev_asset::ensure_keys(dir)?;
    crate::dev_asset::issue_policy(dir, inputs.aaguid, now)?;
    // Enterprise membership authority: custody and CAS pin the issuer.
    crate::dev_enterprise::ensure(dir, now)?;
    // B8.2: the fixture OIDC authority for A4 sign-in, when the operator has
    // created it (`enclave-dev-oidc init --dir <authority>/dev-oidc`). Only
    // its public key is read; custody learns it from this signed target.
    crate::dev_oidc::publish_authority(&dir.join(crate::dev_oidc::DIR), inputs.keys_file, inputs.repo_dir)?;
    let targets_version = crate::devtuf::DevRepo::open_with_keys(inputs.keys_file, inputs.repo_dir)?.version();
    stage(inputs)?;
    Ok(FixtureAuthority {
        aaguid: hex::encode(inputs.aaguid),
        targets_version,
        stage: inputs.stage.to_path_buf(),
    })
}

/// Re-sign the enterprise policy when it is near expiry (24 h maximum), and
/// restage only the enterprise directory. Returns the staged directory.
pub fn renew_enterprise(authority_dir: &Path, stage: &Path) -> EnclaveResult<PathBuf> {
    crate::dev_enterprise::ensure(authority_dir, enclave_crypto::time::now_unix())?;
    let out = stage.join(ENTERPRISE_AUTHORITY_DIR);
    if out.exists() {
        fail!(EINVAL, "FIXTURE_AUTHORITY_STAGE_EXISTS", "{}", out.display());
    }
    std::fs::create_dir_all(&out).map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_STAGE", "{e}"))?;
    copy_enterprise_public(authority_dir, &out)?;
    Ok(out)
}

fn copy(from: &Path, to: &Path) -> EnclaveResult<()> {
    let bytes = std::fs::read(from).map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_READ", "{}: {e}", from.display()))?;
    enclave_core::fsutil::write_private(to, &bytes)
}

fn copy_enterprise_public(authority_dir: &Path, out: &Path) -> EnclaveResult<()> {
    let enterprise = authority_dir.join(crate::dev_enterprise::DIR);
    for name in [crate::dev_enterprise::ISSUER_PUB, crate::dev_enterprise::POLICY] {
        copy(&enterprise.join(name), &out.join(name))?;
    }
    Ok(())
}

fn stage(inputs: &FixtureInputs<'_>) -> EnclaveResult<()> {
    let dir = inputs.authority_dir;
    let custody = inputs.stage.join(CUSTODY_AUTHORITY_DIR);
    let enterprise = inputs.stage.join(ENTERPRISE_AUTHORITY_DIR);
    let cas = inputs.stage.join(CAS_ENTERPRISE_DIR);
    for d in [&custody, &enterprise, &cas] {
        std::fs::create_dir_all(d).map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_STAGE", "{e}"))?;
    }
    use crate::dev_asset::{INVENTORY_PUB, POLICY_FILE, POLICY_PUB};
    use crate::dev_envelope::PUBLIC_FILE as ENVELOPE_PUB;
    for name in [POLICY_FILE, POLICY_PUB, INVENTORY_PUB, ENVELOPE_PUB] {
        copy(&dir.join(name), &custody.join(name))?;
    }
    let installed = inputs.support_root.join(CUSTODY_AUTHORITY_DIR);
    let manifest = manifest(&installed, inputs.profile);
    let bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_MANIFEST", "{e}"))?;
    // The same parser installed custody runs, before anything is staged as usable.
    enclave_custody_vaultd::provisioning::manifest_input_paths(&bytes, inputs.profile)?;
    enclave_core::fsutil::write_private(&custody.join(MANIFEST), &bytes)?;
    copy_enterprise_public(dir, &enterprise)?;
    copy(
        &dir.join(crate::dev_enterprise::DIR).join(crate::dev_enterprise::HOLDER_KEY),
        &cas.join(crate::dev_enterprise::HOLDER_KEY),
    )?;
    // B8.2: CAS's seed client identity, when the fixture runs model seeds.
    crate::fixture_models::stage_consumer(dir, inputs.stage)?;
    Ok(())
}

/// The custody manifest naming installed paths under `installed`.
pub fn manifest(installed: &Path, profile: Profile) -> serde_json::Value {
    use crate::dev_asset::{ASSET, CUSTODIAN, HOST, INVENTORY_PUB, POLICY_FILE, POLICY_PUB};
    use crate::dev_envelope::{NAMESPACE, PUBLIC_FILE as ENVELOPE_PUB, SUBJECT};
    let p = |name: &str| installed.join(name).display().to_string();
    serde_json::json!({
        "v": 1,
        "profile": profile.to_string(),
        "asset_policy_file": p(POLICY_FILE),
        "asset_policy_key_file": p(POLICY_PUB),
        "asset_inventory_key_file": p(INVENTORY_PUB),
        "asset_host_id": HOST,
        "asset_id": ASSET,
        "asset_custodian_id": CUSTODIAN,
        "envelope_policy_key_file": p(ENVELOPE_PUB),
        "envelope_policy_subject": SUBJECT,
        "envelope_policy_namespace": NAMESPACE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn scratch() -> Scratch {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("fixture-authority-{:x}", enclave_core::rng::u64()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    const AAGUID: [u8; 16] = [0xf4; 16];

    fn inputs<'a>(s: &'a Path, stage: &'a Path) -> FixtureInputs<'a> {
        FixtureInputs {
            authority_dir: Box::leak(s.join("authority").into_boxed_path()),
            keys_file: Box::leak(s.join("keys.json").into_boxed_path()),
            repo_dir: Box::leak(s.join("repo").into_boxed_path()),
            input_root: Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../..")),
            aaguid: AAGUID,
            profile: Profile::L2,
            support_root: Path::new("/Library/Application Support/EnterpriseEnclave"),
            stage,
        }
    }

    #[test]
    fn prepare_publishes_the_fixture_oidc_authority_only_when_it_exists() {
        let name = enclave_core::custody_metadata::CustodyTarget::OidcAuthority.target_name();
        let s = scratch();
        crate::ctl::tuf_init(&s.0.join("keys.json"), &s.0.join("repo")).unwrap();
        prepare(&inputs(&s.0, &s.0.join("stage-1"))).unwrap();
        assert!(!s.0.join("repo").join(name).exists(), "no IdP, no authority target");
        crate::dev_oidc::init(&s.0.join("authority").join(crate::dev_oidc::DIR), "fixture passphrase").unwrap();
        prepare(&inputs(&s.0, &s.0.join("stage-2"))).unwrap();
        let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(s.0.join("repo").join(name)).unwrap()).unwrap();
        let public = crate::dev_oidc::signing_key(&s.0.join("authority").join(crate::dev_oidc::DIR)).unwrap().verifying_key();
        assert_eq!(doc["ed25519_public_keys"], serde_json::json!([hex::encode(public.as_bytes())]));
        assert_eq!(doc["issuer"], crate::dev_oidc::ISSUER);
        let targets: serde_json::Value =
            serde_json::from_slice(&std::fs::read(s.0.join("repo/targets.json")).unwrap()).unwrap();
        assert!(targets["signed"]["targets"][name].is_object(), "signed into the distribution");
        // The signing key and passphrase verifier are never staged.
        for entry in walk(&s.0.join("stage-2")) {
            let file = entry.file_name().unwrap().to_string_lossy().to_string();
            assert!(!["signing.key", "passphrase.json"].contains(&file.as_str()), "{file} staged");
        }
    }

    #[test]
    fn prepare_publishes_custody_targets_and_stages_a_manifest_custody_parses() {
        let s = scratch();
        crate::ctl::tuf_init(&s.0.join("keys.json"), &s.0.join("repo")).unwrap();
        let stage = s.0.join("stage");
        let out = prepare(&inputs(&s.0, &stage)).unwrap();
        assert_eq!(out.aaguid, hex::encode(AAGUID));
        let targets: serde_json::Value =
            serde_json::from_slice(&std::fs::read(s.0.join("repo/targets.json")).unwrap()).unwrap();
        for name in [enclave_core::custody_metadata::FIDO_MDS_TARGET, enclave_crypto::hpke_envelope::ENVELOPE_POLICY_TARGET] {
            let custom = &targets["signed"]["targets"][name]["custom"];
            assert!(custom.is_object(), "{name} published");
            assert!(custom.get("classification").is_none() && custom.get("min_profile").is_none(),
                "CAS refuses custody targets with descriptor keys");
            assert!(s.0.join("repo").join(name).is_file());
        }
        let manifest = std::fs::read(stage.join(CUSTODY_AUTHORITY_DIR).join(MANIFEST)).unwrap();
        enclave_custody_vaultd::provisioning::manifest_input_paths(&manifest, Profile::L2).unwrap();
        for name in ["asset-policy.json", "asset-policy.pub", "asset-inventory.pub", "envelope-policy.pub"] {
            assert!(stage.join(CUSTODY_AUTHORITY_DIR).join(name).is_file(), "{name}");
        }
        for name in ["issuer.pub", "policy.json"] {
            assert!(stage.join(ENTERPRISE_AUTHORITY_DIR).join(name).is_file(), "{name}");
        }
        assert!(stage.join(CAS_ENTERPRISE_DIR).join("holder.key").is_file());
        // Issuer private keys never leave the builder's directory.
        for entry in walk(&stage) {
            let name = entry.file_name().unwrap().to_string_lossy().to_string();
            assert!(!["asset-policy.key", "asset-inventory.key", "envelope-policy.key", "issuer.key"].contains(&name.as_str()),
                "issuer key {name} staged");
        }
    }

    #[test]
    fn a_rebuild_reuses_the_issuers() {
        let s = scratch();
        crate::ctl::tuf_init(&s.0.join("keys.json"), &s.0.join("repo")).unwrap();
        let first = s.0.join("stage1");
        prepare(&inputs(&s.0, &first)).unwrap();
        let second = s.0.join("stage2");
        prepare(&inputs(&s.0, &second)).unwrap();
        for name in ["asset-policy.pub", "asset-inventory.pub", "envelope-policy.pub"] {
            assert_eq!(
                std::fs::read(first.join(CUSTODY_AUTHORITY_DIR).join(name)).unwrap(),
                std::fs::read(second.join(CUSTODY_AUTHORITY_DIR).join(name)).unwrap(),
                "{name} must not rotate on rebuild: an installed enrollment pins it"
            );
        }
    }

    #[test]
    fn only_l2_and_a_fresh_stage_are_accepted() {
        let s = scratch();
        let stage = s.0.join("stage");
        let mut i = inputs(&s.0, &stage);
        i.profile = Profile::L1;
        assert!(prepare(&i).unwrap_err().is("FIXTURE_AUTHORITY_PROFILE"));
        std::fs::create_dir_all(&stage).unwrap();
        i.profile = Profile::L2;
        assert!(prepare(&i).unwrap_err().is("FIXTURE_AUTHORITY_STAGE_EXISTS"));
    }

    fn walk(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                out.extend(walk(&path));
            } else {
                out.push(path);
            }
        }
        out
    }
}
