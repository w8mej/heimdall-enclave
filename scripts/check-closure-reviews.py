#!/usr/bin/env python3
"""Validate bounded independent review receipts against their reviewed bytes.

This checks recorded review activity, not release or cryptographic acceptance.
Narrative documents retain their historical hashes in the receipts; only the
reviewed executable source/configuration is compared to current bytes here.
"""
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REVIEWS = "docs/remediation/phase1-20261113/evidence/remaining/reviews/"
RECEIPTS = {
    "phase2": ("phase2-handoff-expanded-remediation.json", "phase2-independent-closure-review"),
    "release": ("release-handoff-expanded-remediation.json", "phase6-independent-reviews"),
}
PRODUCT_PREFIXES = ("crates/", "scripts/", "packaging/", "core/", "adapters/", ".github/")
PRODUCT_FILES = {"FINISHME_LawrenceZipper/verify_handoff.py"}


def validate(root, record, gate):
    errors = []
    before = record.get("source_sha256", record.get("source_sha256_before", {}))
    after = record.get("source_sha256_after", {})
    if (record.get("schema") != 1 or record.get("source_stable") is not True
            or record.get("review_gate") != gate
            or record.get("gate_disposition") != "PASS_REVIEW_PERFORMED"
            or not record.get("reviewer") or record.get("blocking_findings") != []
            or not before or before != after):
        errors.append("INVALID_OR_INCOMPLETE_REVIEW")
    product = {name: expected for name, expected in after.items()
               if name.startswith(PRODUCT_PREFIXES) or name in PRODUCT_FILES}
    if not product:
        errors.append("NO_REVIEWED_PRODUCT_SOURCE")
    for name, expected in product.items():
        try:
            path = (root / name).resolve(strict=True)
            path.relative_to(root)
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                errors.append("CHANGED_REVIEWED_SOURCE: " + name)
        except (OSError, ValueError):
            errors.append("MISSING_OR_EXTERNAL_REVIEWED_SOURCE: " + name)
    return errors, len(product)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("review", choices=RECEIPTS)
    args = parser.parse_args()
    name, gate = RECEIPTS[args.review]
    try:
        record = json.loads((ROOT / REVIEWS / name).read_text())
        errors, count = validate(ROOT, record, gate)
        if args.review == "release":
            snapshot = json.loads((ROOT / "docs/remediation/phase1-20261113/source-snapshot.json").read_text())
            for name in ("core/bootstrap_enclave.sh", "core/hydrate_model.sh"):
                actual = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
                if snapshot["source_sha256"].get(name) != actual:
                    errors.append("UNPINNED_PACKAGE_SUPPORT: " + name)
        report = {"review_gate": gate, "reviewed_product_files": count,
                  "scope": "bounded independent review activity; phases/release remain incomplete",
                  "errors": errors}
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        errors = [str(error)]
        report = {"review_gate": gate, "errors": errors}
    print(json.dumps(report, indent=2))
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
