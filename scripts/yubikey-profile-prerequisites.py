#!/usr/bin/env python3
"""Read-only, source-bound L1/L2/L3 preparation; never grants live authority.

PREPARED means a static plan is available. It does not mean a factor, native
startup, installed identity, or hardware operation has passed. No subprocess,
socket, host configuration, credential, PIN, or hardware API is used here.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

PROFILES = ("L1", "L2", "L3")
ACTIONS = ("A1", "A2", "A3", "A4")
MAX_SOURCE_BYTES = 1024 * 1024
CHECKPOINT_TAG = "yubikey-diagnostics-2026-11-16"
# Exact reviewed inputs, not a claim about the current Git checkout or tag.
# Changed inputs need source review, not an --ignore/--approve override.
SOURCE_PINS = {
    "crates/enclave-core/src/profile.rs": "bc37469c042cfc5828935976842cb6a7189dfd36ef80792947fb99b1e80d587c",
    "crates/enclave-custody-vaultd/src/factors.rs": "8669d97ad438f87a42fe2d9b0d8ae9c59bff229816c33358bc0c5e07b6b78c43",
    "crates/enclave-core/src/supervisor.rs": "700d4db5611721755871666b57d5233aa4b3b01ab8f323fa560855ae32f3acc8",
    "crates/enclave-core/src/supervisor/selected_runtime.rs": "b781367b3ac06cc5ebe8aeb4dac466eff2ae085adeb183c4ace3a8eb3b0765b5",
    "crates/enclave-core/src/deployment.rs": "6af375bd1c7a0e9a4b963c6feeef02461de1d7474f6367eee0d8aca20b7a4f4c",
    "crates/enclave-custody-vaultd/src/service.rs": "695a58a3a8b9798036267e8a40c73cd8b1764b0e3a2d1d752b8e59e96d8da716",
    "scripts/validate-custody-hardware.sh": "50adcd81656bac4363334ce7e34171a308716c71447a72c7d411b563e02ef654",
    "crates/enclave-custody-vaultd/tests/hw_yubikey.rs": "d69b2a56182d30e996465c56793bd0a1fe96fb37a61fc5a3a79efd210271c7af",
    "docs/YUBIKEY_PHYSICAL_DIAGNOSTICS.md": "feade4e8aacfcebdd21e489185caf1c830a8b9c5beda47e214e754c0a4400c3e",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-09.md": "10995bf4ede8d1d78df96df1216dfd440ce0398795ac5d38c0d4b4f9ebbba7eb",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-13.md": "6016b597c7ffbf6a084b78eae94d1c00c26a4c023a3d4f0c565d68bdb54dbdb8",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-19.md": "7b02e8fd86342eed2af76b9d85b054ca058c359e73fdfe97c8fc9a323942a629",
    "docs/releases/yubikey-diagnostics-2026-11-16/CHECKPOINT.json": "6260ff365c03a2a391991d5c5e3006551d8e4c3947cac171f1aa0a41d053c9ea",
    "docs/remediation/yubikey-decisions-20261115/YKD-01.md": "493f2953445a856560a2439eda4e3eab20a93f637afc7f92e454377518352d7c",
    "docs/remediation/yubikey-decisions-20261115/YKD-08.md": "cfde31156bfab60572d07db399b87870fb9124c5b10a2704bda83d81354be63b",
}


def _selection(values, allowed, kind):
    values = tuple(values)
    if (not values or any(type(value) is not str or value not in allowed for value in values)
            or len(values) != len(set(values))):
        raise ValueError("invalid or duplicate " + kind)
    return tuple(value for value in allowed if value in values)


def _source_digest(repo, name):
    """Bounded regular-file read through no-follow directory descriptors."""
    if any(not hasattr(os, flag) for flag in ("O_DIRECTORY", "O_NOFOLLOW", "O_CLOEXEC", "O_NONBLOCK")):
        raise ValueError("safe source reads unavailable on this platform")
    directory = os.open(repo, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        parts = Path(name).parts
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=directory)
            os.close(directory)
            directory = child
        source = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                         dir_fd=directory)
        try:
            before = os.fstat(source)
            if not stat.S_ISREG(before.st_mode) or not 0 <= before.st_size <= MAX_SOURCE_BYTES:
                raise ValueError("source is not a bounded regular file")
            raw = bytearray()
            while len(raw) <= MAX_SOURCE_BYTES:
                block = os.read(source, min(65536, MAX_SOURCE_BYTES + 1 - len(raw)))
                if not block:
                    break
                raw.extend(block)
            after = os.fstat(source)
            fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")
            if (len(raw) != before.st_size or len(raw) > MAX_SOURCE_BYTES
                    or any(getattr(before, field) != getattr(after, field) for field in fields)):
                raise ValueError("source changed during observation")
            return hashlib.sha256(raw).hexdigest()
        finally:
            os.close(source)
    finally:
        os.close(directory)


def required_factors(profile, action):
    """Static mirror of the pinned production factors.rs, ordinary operation."""
    _selection((profile,), PROFILES, "profile")
    _selection((action,), ACTIONS, "action")
    factors = {"SEP_WORKLOAD_KEY"}
    if action != "A1":
        factors.add("TOUCH_ID_COREAUTHUI")
    if profile == "L3":
        factors.add("YUBIKEY_PRESENT")
    if action in ("A3", "A4") and profile in ("L2", "L3"):
        factors.add("YUBIKEY_UP")
        if profile == "L3":
            factors.update(("YUBIKEY_PIN_UV", "ZK_EGRESS_GATE"))
    if action == "A4":
        factors.add("OIDC_STEP_UP")
    return sorted(factors)


def _startup(profile):
    routes = {
        "L1": ("LEGACY_STANDARD_L1", "L1 uses the legacy standard supervisor route; the selected deployment descriptor excludes L1. No installed standard-path acceptance was performed."),
        "L2": ("DEDICATED_L2_SELECTED_REFUSAL", "Selected dedicated_test L2 requires LocalPins, no broker and no shared read-only inputs. It unconditionally refuses missing original owners, current custody task exception assignment, effective PF/root policy/watchers and actual Begin."),
        "L3": ("L3_DECLARED_PROFILE_OUTSIDE_SELECTED_L2", "L3 requires its broker, independent enrolled members/presence, topology and egress controls. The dedicated selected L2 runtime does not implement an L3 preparation route; no fallback or profile downgrade is authorized."),
    }
    route, reason = routes[profile]
    return {"status": "BLOCKED", "route": route, "reason": reason}


def _hardware_modes():
    # A catalog only: deliberately no executable argv, opt-in or launch method.
    modes = (
        ("diagnostic", "scripts/validate-custody-hardware.sh", "INIT/GetInfo discovery; may seize FIDO HID handles and send protocol requests. No enrollment or PIN.", "READ_ONLY_DISCOVERY"),
        ("touchid-diagnostic", "docs/YUBIKEY_PHYSICAL_DIAGNOSTICS.md", "One fresh biometric prompt and temporary nonpermanent SEP key/signature; separate factor observation.", "BIOMETRIC_AND_TEMPORARY_SEP_KEY"),
        ("selection-diagnostic", "docs/YUBIKEY_PHYSICAL_DIAGNOSTICS.md", "INIT/GetInfo and one unsigned selection touch; no credential/assertion/PIN. Acknowledgement is not signed UP/UV or enrolled identity.", "UNSIGNED_SELECTION_TOUCH"),
        ("enrollment-begin", "scripts/validate-custody-hardware.sh", "May create a retained credential and private pending enrollment output after required factors; no deletion rollback.", "CREDENTIAL_CREATION"),
        ("enrollment-activate", "scripts/validate-custody-hardware.sh", "Consumes an independently authenticated asset receipt; fresh Touch ID and profile-appropriate UP/UV, persistent enrollment state and counters.", "ENROLLMENT_ACTIVATION"),
        ("enrollment-renew", "scripts/validate-custody-hardware.sh", "Fresh factors and authenticated asset receipt; advances admission generation while preserving ciphertexts/counter floors.", "ADMISSION_RENEWAL"),
        ("enroll-and-assert", "scripts/validate-custody-hardware.sh", "L3 CTAP harness creates a retained credential and UV assertions; requires built-in UV, hmac-secret and protocol 2 before creation. This harness has no secure PIN provider and does not establish the full SEP/UI ceremony.", "CREDENTIAL_CREATION_AND_ASSERTIONS"),
    )
    return [{"mode": name, "source": source, "status": "BLOCKED", "reason": "TEST_LATER",
             "profiles": ["L3"] if name == "enroll-and-assert" else ["L2", "L3"]
                 if name.startswith("enrollment-") else list(PROFILES),
             "effect_class": effect_class, "effects": effects}
            for name, source, effects, effect_class in modes]


def build_report(repo: Path, profiles=PROFILES, actions=ACTIONS):
    """Return static preparation; never use a copied receipt as live authority."""
    profiles = _selection(profiles, PROFILES, "profile")
    actions = _selection(actions, ACTIONS, "action")
    sources = []
    for name, expected in SOURCE_PINS.items():
        try:
            actual = _source_digest(Path(repo), name)
            reason = "EXACT_REVIEWED_SOURCE" if actual == expected else "SOURCE_CHANGED_REVIEW_REQUIRED"
        except (OSError, ValueError):
            actual, reason = None, "SOURCE_UNAVAILABLE_UNSAFE_OR_UNSTABLE"
        sources.append({"path": name, "expected_sha256": expected, "observed_sha256": actual,
                        "status": "PASS" if actual == expected else "BLOCKED", "reason": reason})
    prepared = all(source["status"] == "PASS" for source in sources)
    cells = []
    for profile in profiles:
        for action in actions:
            factors = required_factors(profile, action)
            key = any(factor.startswith("YUBIKEY_") for factor in factors)
            cell = {
                "profile": profile, "action": action, "required_factors": factors,
                "org_root_additional_factors": ["KOFN_ED25519_QUORUM"]
                    if profile != "L1" and action == "A4" else [],
                "pin_policy": "SECURE_EXISTING_PIN_WHEN_REQUIRED" if profile == "L3" else "NO_TYPED_FIDO2_PIN",
                "external_key_required": key,
                "external_key": {"status": "BLOCKED" if key else "NOT_REQUIRED",
                                 "reason": "Required device/identity/capabilities not inspected; TEST_LATER" if key
                                 else "This profile/action preserves no-key operation; no YubiKey prerequisite."},
                "software": {"status": "PREPARED" if prepared else "BLOCKED",
                             "reason": "Static source-bound preparation only; actual software tests are separate."
                             if prepared else "Reviewed source inputs unavailable or changed; review required."},
                "physical": {"status": "BLOCKED", "reason": "TEST_LATER; native SEP/Touch ID/key factors have not been observed by this tool."},
                "authority": {"status": "BLOCKED", "reason": "Live macOS platform, installed reciprocal root/702/703/current-console identities, signed policy, issuer and action authority are not inspected or granted by static preparation."},
                "startup": _startup(profile),
                "next_action": "Run the separately scoped software plan; retain physical TEST_LATER. Review native identity/authority and this profile's startup prerequisites before any installed execution.",
            }
            if action == "A4":
                cell["independent_authority"] = "Authenticated IdP step-up for every profile; independent organization quorum additionally required for L2/L3 org-root mutations."
            if profile == "L3":
                cell["l3_prerequisites"] = ["independent enrolled custody members and qualified presence",
                    "direct permitted USB topology", "required broker and egress/proof backend",
                    "fresh separate Touch ID and signed UP/UV for A3/A4",
                    "secure host existing-PIN provider only when required; no secret in argv/environment/artifacts"]
            cells.append(cell)
    return {
        "schema": 1, "mode": "prepare", "status": "PREPARED" if prepared else "BLOCKED",
        "profiles": list(profiles), "actions": list(actions), "cells": cells,
        "scope": "STATIC_PREREQUISITES_ONLY",
        "checkpoint_reference": {"tag": CHECKPOINT_TAG, "current_git_or_tag_identity_observed": False},
        "physical_preference": "TEST_LATER", "source_checks": sources,
        "native_platform": {"observed": sys.platform, "status": "BLOCKED",
                            "reason": "LIVE_NATIVE_IDENTITY_AND_AUTHORITY_NOT_VERIFIED"
                            if sys.platform == "darwin" else "MACOS_REQUIRED_FOR_NATIVE_FACTORS"},
        "hardware_modes": _hardware_modes(), "qualification": "NOT_ESTABLISHED",
        "effects": {"source_reads_only": True, "subprocesses": 0, "host_mutations": 0,
                    "device_operations": 0, "pin_operations": 0, "credential_operations": 0},
        "authority_notice": "PREPARED, source hashes, CLI flags and copied reports confer no live authority, factor proof, startup readiness or profile qualification.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--profile", choices=(*PROFILES, "all"), default="all")
    parser.add_argument("--action", choices=(*ACTIONS, "all"), default="all")
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    report = build_report(args.repo, PROFILES if args.profile == "all" else (args.profile,),
                          ACTIONS if args.action == "all" else (args.action,))
    if args.json:
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        print(report["status"] + ": static prerequisites only; physical TEST_LATER; qualification NOT_ESTABLISHED")
        for cell in report["cells"]:
            print("{profile}/{action}: software={software}, external_key={key}, startup=BLOCKED".format(
                profile=cell["profile"], action=cell["action"], software=cell["software"]["status"],
                key=cell["external_key"]["status"]))
    return 0 if report["status"] == "PREPARED" else 77


if __name__ == "__main__":
    sys.exit(main())
