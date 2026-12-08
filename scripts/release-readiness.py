#!/usr/bin/env python3
"""Aggregate retained release gates. No installation, host probes or attestation.

Exit 0: recorded gates complete; 1: incomplete; 2: invalid evidence/inventory.
Scope decisions and independent acceptance must be supplied by their owners.
"""
import argparse
import collections
import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = "docs/remediation/phases3-6-20261113"
MANIFESTS = {
    "phase1": "docs/remediation/phase1-20261113/acceptance.json",
    "phase2": "docs/remediation/phase2-20261113/acceptance.json",
    "phases3-6": PACKAGE + "/acceptance.json",
}
REQUIRED = frozenset({
    "release-scope-and-authorities",
    "phase3-hardware-network-signer",
    "phase3-enterprise-namespace-authority",
    "phase3-served-peer-admission",
    "phase3-whole-plan-contract",
    "phase4-real-model-backend",
    "phase4-real-browser-or-approved-encoder-only",
    "phase5-complete-authenticated-relation",
    "phase5-production-witness-privacy",
    "phase5-independent-crypto-review",
    "phase6-signed-installed-matrix",
    "phase6-recovery-rotation-rollback",
    "phase6-sli-load-resource-deadline",
    "phase6-incident-owner-and-exercise",
    "phase6-independent-reviews",
})


PREDECESSOR_REQUIRED = {
    "phase1": frozenset(['APR002-healthy-native-observation', 'native-sdk-spi-signed-authorization', 'native-deadline-trigger-acceptance', 'APR003-native-allocation-storage', 'APR001-full-protected-release-matrix', 'supported-toolchain-and-device-coverage', 'bounded-Rust189-workspace-compatibility', 'bounded-Linux-device-refusal', 'bounded-Linux-journal-and-release-recovery', 'bounded-Darwin-cached-release-open-recovery', 'bounded-Darwin-exec-selector', 'bounded-native-ordinary-clone-staging']),
    "phase2": frozenset(['installed-root-positive-identity-verification', 'installed-independent-physical-footprint', 'auxiliary-memory-budget-and-breach-journal', 'phase2-independent-closure-review', 'APR007-required-checks-and-actual-CLI', 'APR008-shared-physical-budget-and-callers', 'APR008-SDK-sized-resource-queries', 'MDM-result-envelope-and-verification-propagation', 'TEST-MAINT-01-L3-broker-asset', 'APR013-live-versus-standalone-documents']),
}


def inside(relative):
    path = (ROOT / relative).resolve(strict=True)
    path.relative_to(ROOT)
    return path


def inventory_errors(manifest, required=REQUIRED):
    gates = manifest["required_acceptance"]
    ids = [gate["id"] for gate in gates]
    errors = ["MISSING_GATE: " + name for name in sorted(required - set(ids))]
    if len(ids) != len(set(ids)):
        errors.append("DUPLICATE_GATE")
    if any(gate["status"] not in {"PASS", "INCOMPLETE", "BLOCKED", "FAIL"} for gate in gates):
        errors.append("INVALID_GATE_STATUS")
    if manifest.get("schema") != 1:
        errors.append("INVALID_MANIFEST_SCHEMA")
    return errors


def coverage_status(rows, coverage, scope, passing):
    """Historical dispositions never become current acceptance implicitly."""
    ids = [row["requirement_id"] for row in rows]
    errors = []
    if not ids or len(ids) != len(set(ids)):
        errors.append("EMPTY_OR_DUPLICATE_MATRIX")
    known = set(ids)
    assessments = coverage["assessments"]
    selected = scope.get("selected_obligations", [])
    excluded = scope.get("excluded_obligations", {})
    if (not isinstance(selected, list) or len(selected) != len(set(selected))
            or not isinstance(excluded, dict)):
        raise ValueError("invalid scope obligations")
    if (set(assessments) | set(selected) | set(excluded)) - known:
        errors.append("UNKNOWN_REQUIREMENT")
    if set(selected) & set(excluded):
        errors.append("CONFLICTING_SCOPE")
    for name, assessment in assessments.items():
        if assessment["status"] not in {"PASS", "INCOMPLETE", "BLOCKED"}:
            errors.append("INVALID_ASSESSMENT: " + name)
        if assessment["status"] == "PASS" and (not assessment.get("checks")
                or any(check not in passing for check in assessment["checks"])):
            errors.append("UNVERIFIED_REQUIREMENT: " + name)
    approved = scope.get("status") == "APPROVED"
    if approved:
        if (not scope.get("contract") or not scope.get("profiles")
                or set(scope["profiles"]) - {"L1", "L2", "L3"}
                or not selected):
            errors.append("INVALID_APPROVED_SCOPE")
        if known - (set(selected) | set(excluded)):
            errors.append("UNMAPPED_SCOPE_REQUIREMENTS")
        if any(not isinstance(reason, str) or not reason.strip() for reason in excluded.values()):
            errors.append("UNJUSTIFIED_EXCLUSION")
    elif scope.get("status") != "UNAPPROVED":
        errors.append("INVALID_SCOPE_STATUS")
    remaining = [name for name in selected if assessments.get(name, {}).get("status") != "PASS"]
    return {
        "complete": approved and not remaining and not errors,
        "scope_status": scope.get("status"),
        "historical_rows": len(rows),
        "historical_dispositions": dict(collections.Counter(row["disposition"] for row in rows)),
        "selected_obligations": len(selected) if approved else None,
        "unresolved_selected": remaining if approved else None,
        "current_assessments": len(assessments),
        "errors": errors,
    }


def aggregate(reports, errors, coverage):
    errors = errors + coverage["errors"]
    if set(reports) != set(MANIFESTS):
        errors.append("MISSING_PHASE_REPORT")
    invalid = bool(errors) or any(report["exit_code"] not in {0, 1} for report in reports.values())
    ready = not invalid and coverage["complete"] and all(report["exit_code"] == 0 for report in reports.values())
    code = 2 if invalid else (0 if ready else 1)
    return code, {"ready": ready, "status": ["PASS", "INCOMPLETE", "INVALID_EVIDENCE"][code],
                  "scope": "repository evidence consistency; no native attestation or release authorization",
                  "phases": reports, "coverage": coverage, "errors": errors}


def distribution_inventory(directory):
    """Exact tree identity, including modes; no links, devices or unbounded reads."""
    root = Path(directory)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("distribution must be a directory, not a link")
    result = {}
    def traversal_error(error):
        raise error
    for folder, directories, files in os.walk(root, followlinks=False, onerror=traversal_error):
        for name in directories + files:
            path = Path(folder) / name
            relative = path.relative_to(root).as_posix()
            if any(ord(c) < 32 or ord(c) == 127 for c in relative):
                raise ValueError("unsupported distribution filename")
            metadata = path.lstat()
            entry = {"mode": stat.S_IMODE(metadata.st_mode)}
            if stat.S_ISDIR(metadata.st_mode):
                entry["kind"] = "directory"
            elif stat.S_ISREG(metadata.st_mode):
                entry["kind"] = "file"
                digest = hashlib.sha256()
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                with os.fdopen(descriptor, "rb") as source:
                    opened = os.fstat(source.fileno())
                    if (opened.st_dev, opened.st_ino, opened.st_mode) != (metadata.st_dev, metadata.st_ino, metadata.st_mode):
                        raise ValueError("distribution changed during inventory")
                    for block in iter(lambda: source.read(1024 * 1024), b""):
                        digest.update(block)
                    after = os.fstat(source.fileno())
                    if (opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                        raise ValueError("distribution changed during hashing")
                entry["sha256"] = digest.hexdigest()
            else:
                raise ValueError("distribution contains a link or special file")
            result[relative] = entry
    if not result:
        raise ValueError("empty distribution")
    return result


def package_status(scope, profile, directory):
    """Approved scope owns per-profile artifact pins; observing bytes approves none."""
    reasons = []
    if scope.get("status") != "APPROVED" or profile not in scope.get("profiles", []):
        reasons.append("PACKAGE_PROFILE_NOT_APPROVED")
    inventories = scope.get("package_artifacts")
    expected = inventories.get(profile) if isinstance(inventories, dict) else None
    if not isinstance(expected, dict) or not expected:
        reasons.append("MISSING_APPROVED_PACKAGE_INVENTORY")
    elif any(
        not isinstance(name, str) or not name or PurePosixPath(name).is_absolute()
        or str(PurePosixPath(name)) != name or ".." in PurePosixPath(name).parts
        or not isinstance(entry, dict) or type(entry.get("mode")) is not int
        or not 0 <= entry["mode"] <= 0o777
        or (entry.get("kind") == "directory" and set(entry) != {"kind", "mode"})
        or (entry.get("kind") == "file" and (set(entry) != {"kind", "mode", "sha256"}
            or not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])))
        or entry.get("kind") not in {"file", "directory"}
        for name, entry in expected.items()
    ):
        reasons.append("INVALID_APPROVED_PACKAGE_INVENTORY")
    try:
        observed = distribution_inventory(directory)
        if observed != expected:
            reasons.append("PACKAGE_ARTIFACT_MISMATCH")
    except (OSError, ValueError) as error:
        reasons.append("INVALID_PACKAGE_TREE: " + str(error))
    return {"eligible": not reasons, "profile": profile, "reasons": reasons}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--package-profile", choices=["L1", "L2", "L3"])
    parser.add_argument("--distribution", help="Verify these exact package inputs against approved per-profile pins")
    args = parser.parse_args(argv)
    if bool(args.package_profile) != bool(args.distribution):
        parser.error("--package-profile and --distribution are required together")
    try:
        manifest = json.loads(inside(MANIFESTS["phases3-6"]).read_text())
        errors = inventory_errors(manifest)
        scope = manifest["release_scope"]
        coverage = json.loads(inside(PACKAGE + "/coverage.json").read_text())
        matrix = inside("after_public_release/requirement_code_test_matrix.csv")
        if coverage.get("schema") != 1 or hashlib.sha256(matrix.read_bytes()).hexdigest() != coverage["matrix_sha256"]:
            errors.append("CHANGED_COVERAGE_BASELINE")
        with matrix.open(newline="") as source:
            rows = list(csv.DictReader(source))
        passing = set(manifest["portable_checks"] + manifest.get("native_checks", []))
        result_coverage = coverage_status(rows, coverage, scope, passing)
        if scope.get("status") == "APPROVED":
            snapshot = json.loads(inside(manifest["snapshot"]).read_text())
            if str(inside(scope["contract"]).relative_to(ROOT)) not in snapshot["source_sha256"]:
                errors.append("UNPINNED_SCOPE_CONTRACT")
        spec = importlib.util.spec_from_file_location("phase_gate", ROOT / "scripts/phase1-readiness.py")
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        reports = {}
        for phase, path in MANIFESTS.items():
            if phase in PREDECESSOR_REQUIRED:
                previous = json.loads(inside(path).read_text())
                errors.extend(phase + ": " + error for error in inventory_errors(previous, PREDECESSOR_REQUIRED[phase]))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                code = checker.main(path)
            reports[phase] = {"exit_code": code, "result": json.loads(output.getvalue())}
        code, report = aggregate(reports, errors, result_coverage)
        if args.package_profile:
            package = package_status(scope, args.package_profile, args.distribution)
            report["package"] = package
            if not package["eligible"] and code == 0:
                code = 1
                report.update(ready=False, status="INCOMPLETE")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        code, report = 2, {"ready": False, "status": "INVALID_EVIDENCE", "error": str(error)}
    print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    raise SystemExit(main())
