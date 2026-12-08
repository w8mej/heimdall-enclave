//! Development enterprise membership authority for the `L2` dev fleet.
//!
//! Custody releases a namespace key only to a CAS that proves current
//! enterprise membership (`UnwrapCasKeyAuthorized`). The plain `UnwrapCasKey`
//! path exists only for simulated custody with no authority configured, so a
//! dev fleet on the real Secure Enclave needs an authority of its own.
//!
//! This module is that stand-in: a dev issuer signs a one-member policy (the
//! dev operator, holding the `models` namespace) and CAS holds the member's
//! proof key. Both daemons read the issuer's public key and the policy from
//! the fleet state directory. Nothing in a deployment trusts this issuer;
//! production pins the organization's issuer and policy instead.
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use enclave_core::enterprise_authority::{
    EnterpriseMember, EnterprisePolicy, SignedEnterprisePolicy, MAX_POLICY_TTL_S,
};
use enclave_core::{err, EnclaveResult};

/// Subdirectory of the fleet state directory.
pub const DIR: &str = "dev-enterprise";
const ISSUER_KEY: &str = "issuer.key";
/// Issuer public key (hex).
pub const ISSUER_PUB: &str = "issuer.pub";
/// CAS member proof seed (32 raw bytes, private).
pub const HOLDER_KEY: &str = "holder.key";
/// Signed enterprise policy.
pub const POLICY: &str = "policy.json";
const TRUST_DOMAIN: &str = "dev-fleet.local";
/// The single dev member: the operator running the fleet.
pub const PRINCIPAL: &str = "spiffe://dev-fleet.local/engineer/dev-operator";
/// Re-sign when less than this much validity remains, so a fleet started
/// today keeps a current policy through a long download.
const RENEW_BELOW_S: i64 = MAX_POLICY_TTL_S / 2;
/// Revisions are the signing time in unix seconds (or the last revision + 1
/// if higher), so they never repeat, even after a policy expires or the file
/// is lost. A smaller stored revision predates this rule and is re-signed.
const MIN_TIME_REVISION: u64 = 1_000_000_000;

fn dir(state_dir: &Path) -> PathBuf {
    state_dir.join(DIR)
}

fn read32(path: &Path) -> EnclaveResult<[u8; 32]> {
    std::fs::read(path).ok().and_then(|b| b.try_into().ok())
        .ok_or_else(|| err!(EINVAL, "DEV_ENTERPRISE_KEY", "{}", path.display()))
}

fn key(path: &Path) -> EnclaveResult<SigningKey> {
    if !path.exists() {
        enclave_core::fsutil::write_private(path, &enclave_core::rng::bytes32())?;
    }
    Ok(SigningKey::from_bytes(&read32(path)?))
}

fn current_policy(path: &Path) -> Option<SignedEnterprisePolicy> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// The policy is signed by this issuer and current, judged by the same
/// authority code the daemons run.
fn verifies(issuer: [u8; 32], signed: &SignedEnterprisePolicy, now: i64) -> bool {
    enclave_core::enterprise_authority::EnterpriseAuthority::ephemeral(issuer, signed.clone())
        .refresh(now)
        .is_ok()
}

/// The policy to write at `now`, or `None` while the current one is still
/// valid for at least `RENEW_BELOW_S`. `current` is the stored policy only if
/// it verifies now; `last_revision` is the stored revision even if it does
/// not. Revisions only increase: the daemons refuse a lower or reused
/// revision (`ENTERPRISE_POLICY_ROLLBACK`), and an expired policy re-signed
/// at its old revision was exactly that.
fn next_policy(current: Option<&EnterprisePolicy>, last_revision: u64, holder_hex: &str, now: i64) -> Option<EnterprisePolicy> {
    let member = EnterpriseMember {
        principal: PRINCIPAL.into(),
        generation: 1,
        holder_public_keys: vec![holder_hex.to_owned()],
        namespaces: vec![crate::dev_seed::NAMESPACE.into()],
    };
    if let Some(p) = current {
        if p.members == [member.clone()] && p.issued_unix <= now && p.expires_unix - now >= RENEW_BELOW_S
            && p.revision >= MIN_TIME_REVISION {
            return None;
        }
    }
    let issued_unix = now - 60;
    Some(EnterprisePolicy {
        version: 1,
        revision: u64::try_from(now).unwrap_or(0).max(last_revision.saturating_add(1)).max(MIN_TIME_REVISION),
        trust_domain: TRUST_DOMAIN.into(),
        issued_unix,
        expires_unix: issued_unix + MAX_POLICY_TTL_S,
        members: vec![member],
    })
}

/// Create the issuer and holder keys once, and (re)sign the policy when it
/// is missing, for another holder, or close to expiry.
pub fn ensure(state_dir: &Path, now: i64) -> EnclaveResult<()> {
    let d = dir(state_dir);
    let issuer = key(&d.join(ISSUER_KEY))?;
    let holder = key(&d.join(HOLDER_KEY))?;
    let issuer_hex = hex::encode(issuer.verifying_key().to_bytes());
    enclave_core::fsutil::write_private(&d.join(ISSUER_PUB), issuer_hex.as_bytes())?;
    let holder_hex = hex::encode(holder.verifying_key().to_bytes());
    let issuer_key = issuer.verifying_key().to_bytes();
    let stored = current_policy(&d.join(POLICY));
    let last_revision = stored.as_ref().map_or(0, |s| s.policy.revision);
    let current = stored.filter(|s| verifies(issuer_key, s, now));
    if let Some(policy) = next_policy(current.as_ref().map(|s| &s.policy), last_revision, &holder_hex, now) {
        let signed = SignedEnterprisePolicy::sign(policy, &issuer)?;
        let bytes = serde_json::to_vec(&signed).map_err(|e| err!(EIO, "DEV_ENTERPRISE_POLICY", "{e}"))?;
        enclave_core::fsutil::write_private(&d.join(POLICY), &bytes)?;
    }
    Ok(())
}

/// Custody pins the issuer and reads the policy.
pub fn custody_args(state_dir: &Path) -> Vec<String> {
    let d = dir(state_dir);
    vec![
        "--enterprise-issuer-key-file".into(), d.join(ISSUER_PUB).display().to_string(),
        "--enterprise-policy-file".into(), d.join(POLICY).display().to_string(),
    ]
}

/// CAS pins the same issuer and proves membership with the holder key.
pub fn cas_args(state_dir: &Path) -> Vec<String> {
    let d = dir(state_dir);
    let mut a = custody_args(state_dir);
    a.extend([
        "--enterprise-principal".into(), PRINCIPAL.into(),
        "--enterprise-key-seed-file".into(), d.join(HOLDER_KEY).display().to_string(),
    ]);
    a
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOLDER: &str = "aa";

    #[test]
    fn a_fresh_policy_is_kept_and_a_stale_one_renewed_with_a_higher_revision() {
        let now = 1_800_000_000;
        let first = next_policy(None, 0, HOLDER, now).expect("first policy");
        assert_eq!(first.revision, now as u64);
        assert_eq!(first.expires_unix - first.issued_unix, MAX_POLICY_TTL_S);
        assert!(next_policy(Some(&first), first.revision, HOLDER, now + 3600).is_none(), "still fresh");
        let renewed = next_policy(Some(&first), first.revision, HOLDER, first.expires_unix - RENEW_BELOW_S + 1).expect("renewed");
        assert!(renewed.revision > first.revision);
        let rekeyed = next_policy(Some(&first), first.revision, "bb", now).expect("new holder");
        assert!(rekeyed.revision > first.revision);
        assert_eq!(rekeyed.members[0].holder_public_keys, vec!["bb".to_owned()]);
    }

    /// P2, a day later: the stored policy had expired, so it no longer
    /// verified, and it was re-signed at revision 1 again. Custody had seen
    /// revision 1 with other contents and refused to start
    /// (ENTERPRISE_POLICY_ROLLBACK).
    #[test]
    fn an_expired_or_legacy_policy_is_resigned_above_every_earlier_revision() {
        let now = 1_800_000_000;
        // Expired: not `current`, but its revision still bounds the next one.
        let expired = next_policy(None, 7_000_000_000, HOLDER, now).expect("re-signed");
        assert_eq!(expired.revision, 7_000_000_001);
        // Legacy small revision, still valid: re-signed time-based.
        let legacy = EnterprisePolicy { revision: 1, ..next_policy(None, 0, HOLDER, now).unwrap() };
        let resigned = next_policy(Some(&legacy), 1, HOLDER, now + 60).expect("legacy re-signed");
        assert!(resigned.revision >= MIN_TIME_REVISION);
    }

    #[test]
    fn ensure_writes_a_policy_the_daemons_accept_and_is_stable() {
        let root = std::env::temp_dir().join(format!("dev-ent-{}", hex::encode(enclave_core::rng::bytes32())));
        let now = enclave_crypto::time::now_unix();
        ensure(&root, now).unwrap();
        let d = dir(&root);
        let issuer_hex = std::fs::read_to_string(d.join(ISSUER_PUB)).unwrap();
        let issuer = enclave_core::enterprise_authority::key32(issuer_hex.trim()).unwrap();
        let signed = current_policy(&d.join(POLICY)).unwrap();
        assert!(verifies(issuer, &signed, now));
        let before = std::fs::read(d.join(POLICY)).unwrap();
        ensure(&root, now + 60).unwrap();
        assert_eq!(before, std::fs::read(d.join(POLICY)).unwrap(), "no needless re-sign");
        // The daemons' own loader accepts the file and authorizes the holder.
        let authority = enclave_core::enterprise_authority::EnterpriseAuthority::open(
            enclave_core::enterprise_authority::AuthorityConfig {
                issuer_public_key_hex: issuer_hex.trim().to_owned(),
                policy_path: d.join(POLICY),
            },
            &root.join("state"),
        ).unwrap();
        authority.refresh(now).unwrap();
        let holder = SigningKey::from_bytes(&read32(&d.join(HOLDER_KEY)).unwrap());
        let lease = authority.authorize(&holder.verifying_key().to_bytes(), crate::dev_seed::NAMESPACE, now).unwrap();
        assert_eq!(lease.principal, PRINCIPAL);
        std::fs::remove_dir_all(&root).unwrap();
    }
}
