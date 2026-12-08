#!/usr/bin/env python3
"""Check local links in current remediation documents; no network or host probes."""
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parents[1]
defaults = ["docs/remediation/phase1-20261113/README.md",
            "docs/remediation/phase1-20261113/compatibility-and-fsync.md",
            "docs/remediation/phase1-20261113/verification.md",
            "docs/remediation/phase1-20261113/native-validation.md",
            "docs/remediation/phase1-20261113/release-contract.md",
            "docs/remediation/phase2-20261113/README.md",
            "docs/remediation/phase2-20261113/delivery.md",
            "docs/remediation/phase2-20261113/verification.md",
            "docs/remediation/phases3-6-20261113/README.md",
            "docs/remediation/phases3-6-20261113/operations.md",
            "docs/remediation/phases3-6-20261113/verification.md",
            "docs/remediation/phases3-6-20261113/delivery.md",
            "docs/remediation/current-setup-20261113/README.md",
            "docs/remediation/current-setup-20261113/gates.md",
            "docs/remediation/current-setup-20261113/test-models.md",
            "docs/remediation/current-setup-20261113/delivery.md",
            "docs/remediation/remaining-blockers-20261113/README.md",
            "docs/remediation/remaining-blockers-20261113/assignment.md",
            "docs/remediation/remaining-blockers-20261113/plan-and-privacy.md",
            "docs/remediation/remaining-blockers-20261113/phase1-holder-observer.md",
            "docs/remediation/remaining-blockers-20261113/phase2-memory-breach.md",
            "docs/remediation/remaining-blockers-20261113/phase3-enterprise-authority.md",
            "docs/remediation/remaining-blockers-20261113/phase4.md",
            "docs/remediation/remaining-blockers-20261113/trained-checkpoints.md",
            "docs/remediation/remaining-blockers-20261113/phase5-relation-attempt.md",
            "docs/remediation/remaining-blockers-20261113/phase6-operations-tooling.md",
            "docs/remediation/remaining-blockers-20261113/gate-implications.md",
            "docs/remediation/remaining-blockers-20261113/all25-gate-attempt-register.md",
            "docs/remediation/remaining-blockers-20261113/runner-and-artifact-cleanup.md",
            "docs/remediation/remaining-blockers-20261113/delivery.md",
            "adapters/jamf/README.md",
            "adapters/munki/README.md",
            "docs/TOOL_EXECUTION_CONTRACT.md",
            "docs/FEATURE_AGENT_IFC_AND_DELEGATION.md"]
defaults.extend(str(path.relative_to(ROOT)) for path in sorted((ROOT / "FINISHME_LawrenceZipper").glob("*.md")))
errors = []
checked = 0
for name in sys.argv[1:] or defaults:
    path = (ROOT / name).resolve(strict=True)
    path.relative_to(ROOT)
    for raw in re.findall(r"\[[^\]\n]+\]\(([^)\n]+)\)", path.read_text()):
        target = raw.strip().strip("<>").split("#", 1)[0]
        if not target or re.match(r"[A-Za-z][\w+.-]*:", target):
            continue
        target = re.sub(r":\d+$", "", unquote(target))
        resolved = (path.parent / target).resolve()
        checked += 1
        if not resolved.is_relative_to(ROOT) or not resolved.exists():
            errors.append({"document": name, "target": target})
print(json.dumps({"scope": "local link targets only, no anchor, external URL or runtime acceptance",
                  "links_checked": checked, "errors": errors}, indent=2))
raise SystemExit(bool(errors))
