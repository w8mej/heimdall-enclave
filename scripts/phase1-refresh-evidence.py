#!/usr/bin/env python3
"""Refresh phase-one byte identities, without changing any acceptance outcome.

Run only after reviewing source and retained results. This does not rerun tests,
attest native behavior or promote a failed check. Default is a dry run; --write
updates only the existing phase-one snapshot inside this repository.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "docs/remediation/phase1-20261113"


def digest(path):
    path.resolve(strict=True).relative_to(ROOT)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = PACKAGE / "source-snapshot.json"
    snapshot = json.loads(path.read_text())
    names = subprocess.check_output(["git", "-C", str(ROOT), "ls-files", "-co", "--exclude-standard", "-z"]).decode().split("\0")
    selected = {name for name in names if name and (
        name.startswith(("crates/", "services/", "vendor/", "adapters/", "packaging/", "schemas/", "scripts/tests/")) or name in snapshot["source_sha256"]
        or name in {"docs/TOOL_EXECUTION_CONTRACT.md", "docs/FEATURE_AGENT_IFC_AND_DELEGATION.md", "docs/FEATURE_MDM_FLEET_DISTRIBUTION.md", "docs/SRE_RUNBOOKS.md", "README.md"}
        or name.startswith("scripts/check-")
        or name.startswith(("scripts/phase1-", "scripts/phase4-", "scripts/native/"))
        or name in {"scripts/release-readiness.py", "scripts/aggregate-sli.py", "scripts/fetch-trained-model.py"}
        or name.startswith("docs/remediation/phases3-6-20261113/")
        or name.startswith("docs/remediation/current-setup-20261113/")
        or name.startswith("docs/remediation/remaining-blockers-20261113/")
        or name.startswith("FINISHME_LawrenceZipper/")
        or name == "after_public_release/requirement_code_test_matrix.csv"
        or name in {".github/workflows/ci.yml", "scripts/__init__.py", "core/bootstrap_enclave.sh", "core/hydrate_model.sh"})}
    snapshot["source_sha256"] = {name: digest(ROOT / name) for name in sorted(selected) if (ROOT / name).is_file()}
    snapshot["evidence_sha256"] = {
        str(p.relative_to(ROOT)): digest(p) for p in sorted((PACKAGE / "evidence").rglob("*"))
        if p.is_file() and not p.name.startswith("readiness") and "__pycache__" not in p.parts
    }
    # Generated binaries are not committed or required to remain available.
    # Each historical run retains its own immutable executable digest; this
    # optional map records the most recently observed bytes at surviving paths.
    for name in snapshot["compiled_artifact_sha256"]:
        if (ROOT / name).is_file():
            snapshot["compiled_artifact_sha256"][name] = digest(ROOT / name)
    snapshot["note"] = ("Current source and retained evidence bytes; historical commands keep their own source and binary identities. "
                        "The optional compiled-artifact map describes surviving generated paths, which can be reused by later builds. "
                        "Overlapping runs are not additive test coverage. Snapshot refresh does not alter acceptance gates, rerun checks "
                        "or establish native attestation. Required acceptance remains in acceptance.json; "
                        "historical failures and their verified replacements are retained separately.")
    encoded = json.dumps(snapshot, indent=2) + "\n"
    changed = encoded != path.read_text()
    if args.write:
        path.write_text(encoded)
    print(json.dumps({"snapshot_changed": changed, "written": args.write,
                      "source_files": len(snapshot["source_sha256"]), "evidence_files": len(snapshot["evidence_sha256"])}))


if __name__ == "__main__":
    main()
