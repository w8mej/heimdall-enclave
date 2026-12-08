#!/usr/bin/env python3
"""Validate retained phase-one evidence and report all still-required gates.

Exit0: all listed required gates pass. Exit1: incomplete/blocked acceptance.
Exit2: missing, changed or inconsistent evidence/source. Never installs or probes
the host. This is an evidence-consistency gate, not native attestation.
"""
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "docs/remediation/phase1-20261113"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside(relative):
    path = (ROOT / relative).resolve(strict=True)
    path.relative_to(ROOT)
    return path


def counts_match(output, expected):
    """The outer Rust summary is last; owned child invocations are not additive."""
    counts = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", output)
    return (type(expected) is int and expected > 0 and bool(counts)
            and tuple(map(int, counts[-1])) == (expected, 0, 0)
            and "test result: FAILED." not in output)


def main(manifest_path=None):
    try:
        path = inside(manifest_path) if manifest_path else PACKAGE / "acceptance.json"
        manifest = json.loads(path.read_text())
        snapshot = json.loads(inside(manifest["snapshot"]).read_text())
        errors = []
        for group in ("source_sha256", "evidence_sha256"):
            for relative, expected in snapshot[group].items():
                if digest(inside(relative)) != expected:
                    errors.append("CHANGED: " + relative)
        for relative in manifest["portable_checks"] + manifest.get("native_checks", []):
            record = json.loads(inside(relative).read_text())
            if relative not in snapshot["evidence_sha256"] or record.get("exit_code") != 0 or not record.get("source_stable"):
                errors.append("UNVERIFIED_CHECK: " + relative)
        for relative in manifest.get("native_queue_checks", []):
            record = json.loads(inside(relative).read_text())
            if (relative not in snapshot["evidence_sha256"] or record.get("status") != "PASS"
                    or not record.get("tested_revision") or record["tested_revision"] != record.get("revision")
                    or not record.get("steps") or any(step.get("status") != "PASS" or step.get("exit_code") != 0
                                                      or step.get("stop_reason") for step in record["steps"])):
                errors.append("UNVERIFIED_NATIVE_QUEUE: " + relative)
        passing = manifest["portable_checks"] + manifest.get("native_checks", [])
        for relative, expected in manifest.get("counted_checks", {}).items():
            output = str(Path(relative).with_suffix(".stdout"))
            if (relative not in passing or output not in snapshot["evidence_sha256"]
                    or not counts_match(inside(output).read_text(), expected)):
                errors.append("UNVERIFIED_TEST_COUNT: " + relative)
        for relative, expected in manifest.get("python_counted_checks", {}).items():
            output = str(Path(relative).with_suffix(".stderr"))
            content = inside(output).read_text()
            counts = re.findall(r"Ran (\d+) tests? in", content)
            if (relative not in passing or output not in snapshot["evidence_sha256"]
                    or type(expected) is not int or expected <= 0 or not counts
                    or int(counts[-1]) != expected or not re.search(r"^OK$", content, re.M)):
                errors.append("UNVERIFIED_PYTHON_COUNT: " + relative)
        gates = {gate["id"]: gate for gate in manifest["required_acceptance"]}
        for gate in gates.values():
            if gate["status"] == "PASS" and (not gate.get("checks")
                    or any(check not in passing for check in gate["checks"])):
                errors.append("UNVERIFIED_PASS_GATE: " + gate["id"])
        for gate_id, relative in manifest.get("known_failures", {}).items():
            record = json.loads(inside(relative).read_text())
            if (relative not in snapshot["evidence_sha256"] or gate_id not in gates
                    or (record.get("exit_code") != 0 and gates[gate_id]["status"] == "PASS")):
                errors.append("UNCLEARED_FAILURE: " + gate_id)
        for relative, replacements in manifest.get("resolved_failures", {}).items():
            record = json.loads(inside(relative).read_text())
            if (relative not in snapshot["evidence_sha256"]
                    or type(record.get("exit_code")) is not int or record["exit_code"] == 0
                    or not record.get("source_stable") or not isinstance(replacements, list)
                    or not replacements or any(replacement not in passing for replacement in replacements)):
                errors.append("UNVERIFIED_FAILURE_RESOLUTION: " + relative)
        if errors:
            print(json.dumps({"ready": False, "status": "INVALID_EVIDENCE", "errors": errors}, indent=2))
            return 2
        remaining = [gate for gate in manifest["required_acceptance"] if gate["status"] != "PASS"]
        print(json.dumps({"ready": not remaining, "portable_checks": len(manifest["portable_checks"]),
                          "native_checks": len(manifest.get("native_checks", [])),
                          "native_queue_checks": len(manifest.get("native_queue_checks", [])),
                          "counted_checks": len(manifest.get("counted_checks", {})),
                          "resolved_failures": len(manifest.get("resolved_failures", {})),
                          "status": "INCOMPLETE" if remaining else "PASS", "remaining": remaining}, indent=2))
        return int(bool(remaining))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"ready": False, "status": "INVALID_EVIDENCE", "error": str(error)}))
        return 2


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", help="Repository-contained acceptance manifest; defaults to phase one")
    raise SystemExit(main(parser.parse_args().manifest))
