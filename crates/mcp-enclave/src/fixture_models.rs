//! Fixture model delivery for an installed `L2` fleet (B8.2, WL-01 step 4).
//!
//! An installed `L2` host admits a guarded model only by authenticated
//! download (`AUTHENTICATED_DOWNLOAD_REQUIRED`): CAS fetches namespace-keyed
//! ciphertext over private QUIC with mTLS from the seeds that the signed
//! distribution config names. Custody alone unwraps the namespace key. A
//! production organization runs the seeds, the capability issuer and the
//! publisher. The fixture build acts as all three, exactly like the
//! development fleet (`dev_seed`), with the seed identities and the
//! namespace key in the builder's private fixture directory:
//!
//! 1. `seed_config` (build time, no sudo): seed identities with fixed
//!    loopback listeners the installed CAS sandbox can reach, and the `l2`
//!    distribution config naming CAS's installed client identity. The build
//!    signs it as `enclave-distribution-v1.json`, and `fixture_authority`
//!    stages CAS's client identity for `install.sh`.
//! 2. `namespace_key` (once, as root): installed custody wraps a fresh
//!    `models` key (`WrapCasKey`, an A4 ceremony). The publisher keeps the
//!    key and its wrapped form, as the dev fleet does.
//! 3. `publish_model` (no sudo): encrypt the weights into the seed's
//!    streams, sign the encrypted target and the finalized manifest into a
//!    staged copy of the repository, and stage the manifest bytes for CAS's
//!    store.
//!
//! The seeds then run on loopback (`packaging/macos/fixture-seeds.sh`;
//! under sudo, since macOS reserves port 443 on a specific address for
//! root), and `model admit --manifest` on the installed host has CAS
//! download, verify and hand the runner each model.

use std::path::{Path, PathBuf};

use enclave_core::error::EnclaveResult;
use enclave_core::secret::SecretKey32;
use enclave_core::{err, fail};
use enclave_crypto::namespace::WrappedNamespaceKey;
use enclave_model_runnerd::manifest::{ExecutionClass, ModelManifestV1};
use serde_json::{json, Value};

use crate::devtuf::DevRepo;

/// CAS's client certificate on an installed host (UID 702's state directory).
pub const CONSUMER_CERT: &str = "/var/db/enclave/cas/l2-client.der";
/// CAS's client key seed on an installed host (`_enclavecas`, 0600).
pub const CONSUMER_KEY: &str = "/var/db/enclave/cas/l2-client.key";
/// CAS's peer poison state on an installed host.
pub const CONSUMER_POISON: &str = "/var/db/enclave/cas/l2-poison";
/// Staged directory (in the fixture authority stage) of CAS's client identity.
pub const STAGED_CONSUMER_DIR: &str = "cas-l2";
/// Namespace key and its custody-wrapped form, in the seed directory.
const KEY_FILE: &str = "models.fixture.dek";
const WRAPPED_FILE: &str = "models.fixture.wrapped.json";
/// Upper bound on the A4 ceremony behind `WrapCasKey`.
const CEREMONY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(120);

fn seed_dir(authority_dir: &Path) -> PathBuf {
    authority_dir.join(crate::dev_seed::DIR)
}

/// The installed consumer paths the distribution config names.
pub fn consumer() -> crate::dev_seed::Consumer {
    crate::dev_seed::Consumer {
        certificate: CONSUMER_CERT.into(),
        key: CONSUMER_KEY.into(),
        poison: CONSUMER_POISON.into(),
    }
}

/// Create (or reuse) the fixture seeds and write the signed-to-be `l2`
/// distribution config to `out`. Returns the config.
pub fn seed_config(authority_dir: &Path, out: &Path) -> EnclaveResult<Value> {
    std::fs::create_dir_all(authority_dir).map_err(|e| err!(EIO, "FIXTURE_SEED_DIR", "{e}"))?;
    crate::dev_seed::ensure_fixture(authority_dir)?;
    let config = crate::dev_seed::distribution_config_for(authority_dir, &consumer())?;
    let bytes =
        serde_json::to_vec_pretty(&config).map_err(|e| err!(EIO, "FIXTURE_SEED_CONFIG", "{e}"))?;
    // The parser installed CAS runs, before the build signs anything.
    enclave_swarm_syncd::transport::registry::DistributionConfig::parse(&bytes)?
        .l2
        .ok_or_else(|| err!(EINVAL, "FIXTURE_SEED_CONFIG", "no l2 route"))?;
    enclave_core::fsutil::write_private(out, &bytes)?;
    Ok(config)
}

/// Stage CAS's client identity when the fixture has seeds. Returns whether
/// anything was staged.
pub fn stage_consumer(authority_dir: &Path, stage: &Path) -> EnclaveResult<bool> {
    let d = seed_dir(authority_dir);
    if !d.join("client.key").exists() {
        return Ok(false);
    }
    let out = stage.join(STAGED_CONSUMER_DIR);
    std::fs::create_dir_all(&out).map_err(|e| err!(EIO, "FIXTURE_AUTHORITY_STAGE", "{e}"))?;
    for name in ["client.der", "client.key"] {
        let bytes = std::fs::read(d.join(name))
            .map_err(|e| err!(EIO, "FIXTURE_SEED_READ", "{name}: {e}"))?;
        enclave_core::fsutil::write_private(&out.join(name), &bytes)?;
    }
    Ok(true)
}

/// Return a file written as root under `sudo` to the invoking user, so the
/// builder's unprivileged steps can read and replace it.
pub fn hand_back(path: &Path) -> EnclaveResult<()> {
    if enclave_core::ipc::geteuid() != 0 {
        return Ok(());
    }
    let id = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u32>().ok());
    let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) else {
        return Ok(());
    };
    std::os::unix::fs::chown(path, Some(uid), Some(gid))
        .map_err(|e| err!(EIO, "FIXTURE_HAND_BACK", "{}: {e}", path.display()))
}

/// Have installed custody wrap a fresh `models` namespace key (root; one A4
/// ceremony), and keep it with the seeds. An existing key is reused.
pub fn namespace_key(
    env: &crate::ctl::Env,
    authority_dir: &Path,
) -> EnclaveResult<WrappedNamespaceKey> {
    use enclave_custody_vaultd::service::{VaultRequest, VaultResponse};
    if env.dev {
        fail!(
            EINVAL,
            "FIXTURE_NAMESPACE_KEY_DEV",
            "the development fleet keeps its own key"
        );
    }
    let d = seed_dir(authority_dir);
    if !d.is_dir() {
        fail!(
            EINVAL,
            "FIXTURE_SEED_MISSING",
            "run `tuf custody-fixture seed-config` and build first"
        );
    }
    if let Ok((_, wrapped)) = cached_key(authority_dir) {
        return Ok(wrapped);
    }
    let key = enclave_core::rng::bytes32();
    let mut custody = env.connect(enclave_core::daemon::DaemonId::CustodyVault)?;
    custody.set_timeout(Some(CEREMONY_TIMEOUT))?;
    let request = VaultRequest::WrapCasKey {
        namespace: crate::dev_seed::NAMESPACE.into(),
        epoch: 1,
        wrapping_epoch: 1,
        key: enclave_crypto::namespace::SecretMaterial(key.to_vec()),
    };
    crate::custody_notice::show_for_profile(&env.profile.to_string());
    let wrapped = match custody.call(&request)? {
        VaultResponse::WrappedCasKey(wrapped) => wrapped,
        _ => fail!(EIO, "UNEXPECTED_RESPONSE"),
    };
    let encoded =
        serde_json::to_vec(&wrapped).map_err(|e| err!(EIO, "FIXTURE_NAMESPACE_KEY", "{e}"))?;
    for (name, bytes) in [(KEY_FILE, &key[..]), (WRAPPED_FILE, &encoded[..])] {
        enclave_core::fsutil::write_private(&d.join(name), bytes)?;
        hand_back(&d.join(name))?;
    }
    Ok(wrapped)
}

fn cached_key(authority_dir: &Path) -> EnclaveResult<(SecretKey32, WrappedNamespaceKey)> {
    let d = seed_dir(authority_dir);
    let missing = || {
        err!(EINVAL, "FIXTURE_NAMESPACE_KEY_MISSING", "run `sudo mcp-enclave --profile L2 tuf custody-fixture namespace-key` on the installed host")
    };
    let key: [u8; 32] = std::fs::read(d.join(KEY_FILE))
        .map_err(|_| missing())?
        .try_into()
        .map_err(|_| err!(EINVAL, "FIXTURE_NAMESPACE_KEY"))?;
    let wrapped: WrappedNamespaceKey =
        serde_json::from_slice(&std::fs::read(d.join(WRAPPED_FILE)).map_err(|_| missing())?)
            .map_err(|_| err!(EINVAL, "FIXTURE_NAMESPACE_KEY"))?;
    if wrapped.namespace != crate::dev_seed::NAMESPACE {
        fail!(EINVAL, "FIXTURE_NAMESPACE_KEY");
    }
    Ok((SecretKey32::new(key), wrapped))
}

/// Refuse weights whose declared backend this build cannot load; rewinds.
pub(crate) fn require_runnable(
    weights: &mut (impl std::io::Read + std::io::Seek),
) -> EnclaveResult<()> {
    let metadata = enclave_model_runnerd::safetensors::read_metadata(weights)?;
    weights
        .seek(std::io::SeekFrom::Start(0))
        .map_err(|e| err!(EIO, "WEIGHTS_SEEK", "{e}"))?;
    enclave_model_runnerd::backends::mlx::require_backend_available(
        metadata.get("enclave_adapter.backend").map(String::as_str),
    )
}

/// One model to publish.
#[derive(Debug)]
pub struct ModelInput<'a> {
    /// Declared execution class (must match the manifest).
    pub class: ExecutionClass,
    /// Publisher manifest.
    pub manifest: &'a Path,
    /// Weights file.
    pub weights: &'a Path,
}

/// Where a publication goes.
#[derive(Debug)]
pub struct Publication<'a> {
    /// Builder-private fixture directory (seeds and namespace key).
    pub authority_dir: &'a Path,
    /// TUF signing keys.
    pub keys_file: &'a Path,
    /// Staged repository copy to sign into (pushed with `tuf refresh`).
    pub repo_dir: &'a Path,
    /// Staged files for CAS's store (`/opt/enterprise/enclave/cas`).
    pub store_dir: &'a Path,
}

/// Encrypt `input` to the seeds and sign its target and finalized manifest.
pub fn publish_model(out: &Publication<'_>, input: &ModelInput<'_>) -> EnclaveResult<Value> {
    use enclave_core::profile::Profile;
    let manifest = std::fs::read(input.manifest)
        .map_err(|e| err!(EIO, "READ", "{}: {e}", input.manifest.display()))?;
    let parsed = ModelManifestV1::from_json(&manifest)?;
    if parsed.execution_class != input.class {
        fail!(
            EACCES,
            "EXECUTION_CLASS_MISMATCH",
            "--class {} but the manifest declares {}",
            input.class.name(),
            parsed.execution_class.name()
        );
    }
    // The checks the installed bind runs, before hours of encryption and download.
    parsed.validate()?;
    enclave_model_runnerd::adapter::AdapterControls::bind(&parsed)?.admit_on(Profile::L2)?;
    let manifest_target = enclave_model_runnerd::service::model_manifest_target(&parsed.model_id)?;
    let target = format!("{}.safetensors", parsed.model_id);
    // The weights target and manifest are named by model id: a second model
    // with the same id would silently replace the first's signed targets.
    if out.store_dir.join(&manifest_target).exists() {
        fail!(EALREADY, "FIXTURE_MODEL_ID_REUSED", "{} is already published in this stage", parsed.model_id);
    }
    let (dek, wrapped) = cached_key(out.authority_dir)?;
    let mut weights =
        std::fs::File::open(input.weights).map_err(|e| err!(EIO, "WEIGHTS_OPEN", "{e}"))?;
    // Refuse in seconds a model the installed (release) runner could never
    // bind, before hours of encryption and download.
    require_runnable(&mut weights)?;
    let (length, hashes) = crate::devtuf::hash_reader(&mut weights)?;
    let root = hashes["blake3"].clone();
    let mut custom = crate::ctl::target_custom(&parsed);
    custom["jurisdiction_shard"] = json!(crate::dev_seed::SHARD);
    custom["encrypted_transport"] = crate::dev_seed::publish(
        out.authority_dir,
        &mut weights,
        length,
        &root,
        &dek,
        &wrapped,
    )?;
    let mut repo = DevRepo::open_with_keys(out.keys_file, out.repo_dir)?;
    repo.add_target_file(
        &target,
        enclave_crypto::tuf::TargetFile {
            length,
            hashes,
            custom: Some(custom),
        },
    )?;
    let (finalized, cas_uri) = crate::ctl::admission_manifest(true, manifest, &root, &target)?;
    repo.add_target(&manifest_target, &finalized, json!({}))?;
    std::fs::create_dir_all(out.store_dir).map_err(|e| err!(EIO, "FIXTURE_STORE_STAGE", "{e}"))?;
    let staged = out.store_dir.join(&manifest_target);
    enclave_core::fsutil::write_private(&staged, &finalized)?;
    Ok(json!({
        "model_id": parsed.model_id,
        "class": input.class.name(),
        "target": target,
        "cas_uri": cas_uri,
        "manifest_target": manifest_target,
        "manifest": staged,
        "length": length,
        "targets_version": repo.version(),
    }))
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
        let path =
            std::env::temp_dir().join(format!("fixture-models-{:x}", enclave_core::rng::u64()));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    #[test]
    fn seed_config_routes_installed_cas_to_loopback_443() {
        let s = scratch();
        let out = s.0.join("distribution.json");
        seed_config(&s.0, &out).unwrap();
        let bytes = std::fs::read(&out).unwrap();
        let l2 = enclave_swarm_syncd::transport::registry::DistributionConfig::parse(&bytes)
            .unwrap()
            .l2
            .unwrap();
        assert_eq!(l2.client_key_seed_path, CONSUMER_KEY);
        assert_eq!(l2.client_certificate_der_path, CONSUMER_CERT);
        assert_eq!(l2.poison_state_dir, CONSUMER_POISON);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(v["l2"]["peer"]["address"], "127.0.0.1:443");
        assert_eq!(v["l2"]["issuer"]["address"], "127.0.0.1:443");
        let extra: Vec<&str> = v["l2"]["additional_peers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["peer"]["address"].as_str().unwrap())
            .collect();
        let want: Vec<String> = (2..=crate::dev_seed::SEEDS)
            .map(|n| format!("127.0.0.{n}:443"))
            .collect();
        assert_eq!(extra, want);
        // Reused, not regenerated: the build signs one stable identity.
        let again = s.0.join("again.json");
        seed_config(&s.0, &again).unwrap();
        assert_eq!(std::fs::read(&again).unwrap(), bytes);
    }

    #[test]
    fn the_config_passes_the_builds_public_trust_scan() {
        // packaging/macos/public-trust.sh refuses these in any trust file.
        let s = scratch();
        let out = s.0.join("d.json");
        seed_config(&s.0, &out).unwrap();
        let text = std::fs::read_to_string(&out).unwrap();
        assert!(!text.contains("PRIVATE KEY-----"));
        for key in [
            "private",
            "private_key",
            "secret",
            "secret_key",
            "seed",
            "signing_seed",
        ] {
            let quoted = format!("\"{key}\"");
            let found = text.match_indices(&quoted).any(|(i, _)| {
                text[i + quoted.len()..]
                    .trim_start_matches([' ', '\t', '\n'])
                    .starts_with(':')
            });
            assert!(!found, "trust scan would refuse key {quoted}");
        }
        let script = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../packaging/macos/public-trust.sh"
        ))
        .unwrap();
        assert!(
            script.contains("private|private_key|secret|secret_key|seed|signing_seed"),
            "scan patterns changed; update this test"
        );
    }

    #[test]
    fn a_development_only_backend_is_refused_before_any_work_in_release_builds() {
        let header = |backend: &str| {
            let json =
                format!("{{\"__metadata__\":{{\"enclave_adapter.backend\":\"{backend}\"}}}}");
            let mut bytes = (json.len() as u64).to_le_bytes().to_vec();
            bytes.extend_from_slice(json.as_bytes());
            bytes.extend_from_slice(&[0; 16]);
            std::io::Cursor::new(bytes)
        };
        for backend in [
            "mlx_llama_v1",
            "mlx_rwkv7_v1",
            "mlx_eagle3_v1",
            "mlx_vjepa2_v1",
            "mlx_llada_v1",
        ] {
            let mut weights = header(backend);
            let outcome = require_runnable(&mut weights);
            if enclave_model_runnerd::backends::mlx::ENABLED {
                outcome.unwrap();
                assert_eq!(weights.position(), 0, "rewound for hashing");
            } else {
                assert!(outcome.unwrap_err().is("MLX_DEVELOPMENT_ONLY"), "{backend}");
            }
        }
        // Reference and CoreML artifacts are unaffected.
        require_runnable(&mut header("coreml_linear_v1")).unwrap();
        let package = enclave_model_runnerd::zoo::package(ExecutionClass::ArCausal).unwrap();
        require_runnable(&mut std::io::Cursor::new(package.weights)).unwrap();
    }

    #[test]
    fn consumer_identity_is_staged_only_when_seeds_exist() {
        let s = scratch();
        assert!(!stage_consumer(&s.0, &s.0.join("stage")).unwrap());
        seed_config(&s.0, &s.0.join("d.json")).unwrap();
        assert!(stage_consumer(&s.0, &s.0.join("stage")).unwrap());
        let staged = s.0.join("stage").join(STAGED_CONSUMER_DIR);
        assert_eq!(
            std::fs::read(staged.join("client.key")).unwrap(),
            std::fs::read(seed_dir(&s.0).join("client.key")).unwrap()
        );
        assert!(staged.join("client.der").exists());
    }

    #[test]
    fn publishing_without_the_custody_wrapped_key_refuses_before_any_work() {
        let s = scratch();
        seed_config(&s.0, &s.0.join("d.json")).unwrap();
        let package = enclave_model_runnerd::zoo::package(ExecutionClass::ArCausal).unwrap();
        std::fs::write(s.0.join("m.json"), package.manifest_bytes()).unwrap();
        std::fs::write(s.0.join("w.bin"), &package.weights).unwrap();
        let out = Publication {
            authority_dir: &s.0,
            keys_file: &s.0.join("keys.json"),
            repo_dir: &s.0.join("repo"),
            store_dir: &s.0.join("store"),
        };
        let input = ModelInput {
            class: ExecutionClass::ArCausal,
            manifest: &s.0.join("m.json"),
            weights: &s.0.join("w.bin"),
        };
        let e = publish_model(&out, &input).unwrap_err();
        assert!(e.is("FIXTURE_NAMESPACE_KEY_MISSING"), "{e}");
        assert!(!s.0.join("store").exists());
    }

    #[test]
    fn a_published_model_is_an_encrypted_target_with_a_finalized_signed_manifest() {
        let s = scratch();
        seed_config(&s.0, &s.0.join("d.json")).unwrap();
        let d = seed_dir(&s.0);
        let dek = [9u8; 32];
        let wrapped = enclave_crypto::namespace::wrap(
            crate::dev_seed::NAMESPACE,
            1,
            1,
            &dek,
            &SecretKey32::new([6; 32]),
        )
        .unwrap();
        std::fs::write(d.join(KEY_FILE), dek).unwrap();
        std::fs::write(d.join(WRAPPED_FILE), serde_json::to_vec(&wrapped).unwrap()).unwrap();
        let class = ExecutionClass::ArCausal;
        let package = enclave_model_runnerd::zoo::package(class).unwrap();
        std::fs::write(s.0.join("m.json"), package.manifest_bytes()).unwrap();
        std::fs::write(s.0.join("w.bin"), &package.weights).unwrap();
        let repo_dir = s.0.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        let out = Publication {
            authority_dir: &s.0,
            keys_file: &s.0.join("keys.json"),
            repo_dir: &repo_dir,
            store_dir: &s.0.join("store"),
        };
        let input = ModelInput {
            class,
            manifest: &s.0.join("m.json"),
            weights: &s.0.join("w.bin"),
        };
        let published = publish_model(&out, &input).unwrap();
        let repo = DevRepo::open_with_keys(&s.0.join("keys.json"), &repo_dir).unwrap();
        let target = published["target"].as_str().unwrap();
        let root = repo.target_hash(target, "blake3").unwrap();
        assert_eq!(root, blake3::hash(&package.weights).to_hex().as_str());
        let staged = std::fs::read(published["manifest"].as_str().unwrap()).unwrap();
        let finalized = ModelManifestV1::from_json(&staged).unwrap();
        assert_eq!(finalized.artifact.blake3, root);
        assert_eq!(
            finalized.artifact.cas_uri,
            published["cas_uri"].as_str().unwrap()
        );
        // A second model with the same id would replace this one's targets.
        assert!(publish_model(&out, &input).unwrap_err().is("FIXTURE_MODEL_ID_REUSED"));
        // What the installed admission does with it.
        let (forwarded, uri) =
            crate::ctl::admission_manifest(false, staged.clone(), &root, target).unwrap();
        assert_eq!((forwarded, uri), (staged, finalized.artifact.cas_uri));
    }
}
