//! Signed host configuration distributed via TUF (GAP-20, ADR-007 §3).

use std::collections::BTreeMap;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::daemon::DaemonId;
use crate::error::EnclaveResult;
use crate::profile::Profile;
use crate::{err, fail};

/// Reserved TUF target name for the host configuration.
pub const HOST_CONFIG_TARGET: &str = "enclave-host-config.json";

/// Bound configuration parsing independently of artifact-size limits.
pub const MAX_HOST_CONFIG_BYTES: usize = 64 * 1024;

/// Versioned calibration payload whose digest is pinned by the host config.
pub const CALIBRATION_CORPUS_TARGET: &str = "enclave-calib-eval-v1.jsonl";

/// Longest A2 Touch ID lease for L2 namespace access (FS-703 §4.1, YKD-09).
pub const MAX_A2_LEASE_S: u32 = 900;
/// Shortest configurable A2 lease: one custody key lease plus margin.
pub const MIN_A2_LEASE_S: u32 = 60;

/// How UID 703 releases L2 namespace keys for model reads (FS-703 §3.5,
/// Option C). Signed with the host config, so a local process cannot relax it.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum NamespaceAccess {
    /// Spec default: the Secure Enclave-only access envelope, released after
    /// Touch ID under an A2 lease of `lease_ttl_s` seconds, scoped to (caller
    /// SPIFFE ID, namespace, intent root). No YubiKey.
    A2Lease {
        /// Lease lifetime, `MIN_A2_LEASE_S..=MAX_A2_LEASE_S`.
        lease_ttl_s: u32,
    },
    /// Stricter: every release runs the A3 Touch ID + YubiKey ceremony on the
    /// YubiKey-bound admin envelope.
    A3PerUnwrap,
}

impl Default for NamespaceAccess {
    fn default() -> Self {
        Self::A2Lease { lease_ttl_s: MAX_A2_LEASE_S }
    }
}

impl NamespaceAccess {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
    /// Refuse a lease outside the YKD-09 bound.
    pub fn validate(&self) -> EnclaveResult<()> {
        if let Self::A2Lease { lease_ttl_s } = self {
            if !(MIN_A2_LEASE_S..=MAX_A2_LEASE_S).contains(lease_ttl_s) {
                fail!(EINVAL, "HOST_CONFIG_INVALID", "l2_namespace_access lease_ttl_s outside {MIN_A2_LEASE_S}..={MAX_A2_LEASE_S}");
            }
        }
        Ok(())
    }
}

/// The signed host configuration payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EnclaveHostConfig {
    /// Workstation profile floor.
    pub profile_floor: Profile,
    /// UID 704's custody-grant public key (hex-encoded Ed25519).
    pub ifc_grant_public_key: String,
    /// Optional OHTTP gateway key config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ohttp_key_config: Option<String>,
    /// BLAKE3 digest of the calibration corpus.
    pub calibration_corpus_digest: String,
    /// BLAKE3 digest of the STARK verifying key (vk).
    pub vk_digest: String,
    /// BLAKE3 digest of the MCP tool lock.
    pub mcp_lock_digest: String,
    /// BLAKE3 digest of the FIDO MDS allowlist.
    pub fido_mds_allowlist_digest: String,
    /// Optional codesign pins for LocalPins mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codesign_pins: Option<BTreeMap<String, String>>,
    /// L2 namespace-key release mode; absent means the spec default.
    #[serde(default, skip_serializing_if = "NamespaceAccess::is_default")]
    pub l2_namespace_access: NamespaceAccess,
}

impl EnclaveHostConfig {
    /// Validate structural fields of the host config.
    pub fn validate(&self) -> EnclaveResult<()> {
        if self.ifc_grant_public_key.len() != 64 || hex::decode(&self.ifc_grant_public_key).is_err()
        {
            fail!(
                EINVAL,
                "HOST_CONFIG_INVALID",
                "invalid ifc_grant_public_key (must be 64-hex chars)"
            );
        }
        for (name, d) in [
            ("calibration_corpus_digest", &self.calibration_corpus_digest),
            ("vk_digest", &self.vk_digest),
            ("mcp_lock_digest", &self.mcp_lock_digest),
            ("fido_mds_allowlist_digest", &self.fido_mds_allowlist_digest),
        ] {
            if d.len() != 64 || hex::decode(d).is_err() {
                fail!(
                    EINVAL,
                    "HOST_CONFIG_INVALID",
                    "invalid {name} (must be 64-hex chars)"
                );
            }
        }
        self.l2_namespace_access.validate()?;
        Ok(())
    }

    /// Refuse a requested daemon profile below this authenticated floor.
    /// Callers must obtain this payload through verified TUF/CAS, not local JSON.
    pub fn admit_profile(&self, requested: Profile) -> EnclaveResult<()> {
        self.validate()?;
        if requested < self.profile_floor {
            fail!(EPERM, "HOST_PROFILE_BELOW_FLOOR",
                "requested {requested} is below signed host floor {}", self.profile_floor);
        }
        Ok(())
    }

    /// Parse and validate from JSON bytes.
    pub fn from_json_bytes(bytes: &[u8]) -> EnclaveResult<Self> {
        if bytes.len() > MAX_HOST_CONFIG_BYTES {
            fail!(E2BIG, "HOST_CONFIG_TOO_LARGE");
        }
        let config: Self =
            serde_json::from_slice(bytes).map_err(|e| err!(EINVAL, "HOST_CONFIG_DECODE", "{e}"))?;
        config.validate()?;
        Ok(config)
    }

    /// Serialize to canonical JSON bytes.
    pub fn to_json_bytes(&self) -> EnclaveResult<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec_pretty(self).map_err(|e| err!(EINVAL, "HOST_CONFIG_ENCODE", "{e}"))
    }
}

/// Fetch arbitrary TUF target payload from UID 702 (SwarmSync) over UDS.
pub fn fetch_tuf_target(socket_dir: &Path, target: &str, dev: bool) -> EnclaveResult<Vec<u8>> {
    let cas_sock = socket_dir
        .join(DaemonId::SwarmSync.dir_name())
        .join(format!("{}.sock", DaemonId::SwarmSync.dir_name()));

    #[derive(Serialize)]
    enum CasFetchReq<'a> {
        FetchTarget { target: &'a str },
        FetchHostConfig,
    }
    #[derive(Deserialize)]
    enum CasFetchResp {
        Bytes(serde_bytes::ByteBuf),
    }

    let mut c = if dev {
        crate::ipc::Client::connect(&cas_sock, crate::ipc::geteuid())?
    } else {
        crate::ipc::Client::connect_verified(
            &cas_sock,
            DaemonId::SwarmSync.uid(),
            Some(&crate::codesign::CodeRequirement::daemon(
                DaemonId::SwarmSync,
            )),
        )?
    };

    let request = if target == HOST_CONFIG_TARGET {
        CasFetchReq::FetchHostConfig
    } else {
        CasFetchReq::FetchTarget { target }
    };
    let resp: CasFetchResp = c.call(&request)?;
    match resp {
        CasFetchResp::Bytes(b) => Ok(b.into_vec()),
    }
}

/// Fetch and verify the signed host configuration from UID 702 (SwarmSync).
pub fn fetch_host_config(socket_dir: &Path, dev: bool) -> EnclaveResult<EnclaveHostConfig> {
    let bytes = fetch_tuf_target(socket_dir, HOST_CONFIG_TARGET, dev)?;
    EnclaveHostConfig::from_json_bytes(&bytes)
}

/// Authenticate the host configuration and admit the exact requested profile.
/// Development uses same-UID fixture authentication; production pins CAS UID and
/// signing identity. Missing, stale, malformed or unauthenticated config refuses.
pub fn require_profile_floor(socket_dir: &Path, requested: Profile, dev: bool) -> EnclaveResult<()> {
    fetch_host_config(socket_dir, dev)?.admit_profile(requested)
}

/// Longest a starting daemon waits for CAS to accept connections.
pub const STARTUP_CAS_WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// [`require_profile_floor`] for daemon start: while CAS is not yet accepting
/// connections (it is often restarting at the same time, as after a wipe
/// that killed every daemon), wait up to [`STARTUP_CAS_WAIT`] instead of
/// exiting into launchd's restart throttle. Any other refusal is final.
pub fn require_profile_floor_at_start(socket_dir: &Path, requested: Profile, dev: bool) -> EnclaveResult<()> {
    wait_for_cas(STARTUP_CAS_WAIT, std::time::Duration::from_millis(500),
        || require_profile_floor(socket_dir, requested, dev))
}

fn wait_for_cas(limit: std::time::Duration, poll: std::time::Duration,
    mut attempt: impl FnMut() -> EnclaveResult<()>) -> EnclaveResult<()> {
    let started = std::time::Instant::now();
    let mut waited = false;
    loop {
        match attempt() {
            Err(error) if error.is("IPC_CONNECT") && started.elapsed() < limit => {
                if !waited {
                    eprintln!("STARTUP_WAITING_FOR_CAS {error}");
                    waited = true;
                }
                std::thread::sleep(poll);
            }
            result => {
                if waited {
                    eprintln!("STARTUP_CAS_WAIT_DONE elapsed_ms={} ok={}", started.elapsed().as_millis(), result.is_ok());
                }
                return result;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_starting_daemon_waits_for_cas_and_nothing_else() {
        use std::time::Duration;
        let ms = Duration::from_millis;
        // CAS comes up on the third try.
        let mut tries = 0;
        assert!(wait_for_cas(ms(500), ms(1), || {
            tries += 1;
            if tries < 3 { Err(crate::err!(EIO, "IPC_CONNECT")) } else { Ok(()) }
        }).is_ok());
        assert_eq!(tries, 3);
        // A real refusal is final at once.
        let mut tries = 0;
        let error = wait_for_cas(ms(500), ms(1), || { tries += 1; Err(crate::err!(EACCES, "PROFILE_FLOOR_EXCEEDED")) }).unwrap_err();
        assert!(error.is("PROFILE_FLOOR_EXCEEDED"));
        assert_eq!(tries, 1);
        // CAS never comes: the wait is bounded.
        let started = std::time::Instant::now();
        assert!(wait_for_cas(ms(30), ms(5), || Err(crate::err!(EIO, "IPC_CONNECT"))).unwrap_err().is("IPC_CONNECT"));
        assert!(started.elapsed() < ms(500));
    }

    fn base() -> EnclaveHostConfig {
        EnclaveHostConfig {
            profile_floor: Profile::L2, ifc_grant_public_key: "01".repeat(32), ohttp_key_config: None,
            calibration_corpus_digest: "02".repeat(32), vk_digest: "03".repeat(32), mcp_lock_digest: "04".repeat(32),
            fido_mds_allowlist_digest: "05".repeat(32), codesign_pins: None, l2_namespace_access: Default::default(),
        }
    }

    #[test]
    fn namespace_access_defaults_to_the_a2_lease_and_stays_off_the_wire() {
        let cfg = base();
        let json = String::from_utf8(cfg.to_json_bytes().unwrap()).unwrap();
        assert!(!json.contains("l2_namespace_access"), "existing signed configs keep their bytes");
        assert_eq!(EnclaveHostConfig::from_json_bytes(json.as_bytes()).unwrap().l2_namespace_access, NamespaceAccess::A2Lease { lease_ttl_s: 900 });
        let strict = EnclaveHostConfig { l2_namespace_access: NamespaceAccess::A3PerUnwrap, ..base() };
        let bytes = strict.to_json_bytes().unwrap();
        assert!(String::from_utf8(bytes.clone()).unwrap().contains("\"a3_per_unwrap\""));
        assert_eq!(EnclaveHostConfig::from_json_bytes(&bytes).unwrap(), strict);
    }

    #[test]
    fn namespace_access_refuses_leases_outside_the_ykd09_bound_and_unknown_modes() {
        for ttl in [0, 59, 901, u32::MAX] {
            let cfg = EnclaveHostConfig { l2_namespace_access: NamespaceAccess::A2Lease { lease_ttl_s: ttl }, ..base() };
            assert!(cfg.validate().is_err(), "{ttl}");
        }
        let mut value: serde_json::Value = serde_json::from_slice(&base().to_json_bytes().unwrap()).unwrap();
        value["l2_namespace_access"] = serde_json::json!({"mode": "none"});
        assert!(EnclaveHostConfig::from_json_bytes(&serde_json::to_vec(&value).unwrap()).is_err());
        value["l2_namespace_access"] = serde_json::json!({"mode": "a2_lease", "lease_ttl_s": 300, "extra": 1});
        assert!(EnclaveHostConfig::from_json_bytes(&serde_json::to_vec(&value).unwrap()).is_err());
    }

    #[test]
    fn host_config_roundtrip_and_validation() {
        let cfg = EnclaveHostConfig {
            profile_floor: Profile::L2,
            ifc_grant_public_key: "01".repeat(32),
            ohttp_key_config: None,
            calibration_corpus_digest: "02".repeat(32),
            vk_digest: "03".repeat(32),
            mcp_lock_digest: "04".repeat(32),
            fido_mds_allowlist_digest: "05".repeat(32),
            codesign_pins: None,
        l2_namespace_access: Default::default(),
    
        };

        let bytes = cfg.to_json_bytes().unwrap();
        let loaded = EnclaveHostConfig::from_json_bytes(&bytes).unwrap();
        assert_eq!(cfg, loaded);

        let mut bad = cfg.clone();
        bad.ifc_grant_public_key = "invalid".into();
        assert!(bad.validate().is_err());
    }
}
