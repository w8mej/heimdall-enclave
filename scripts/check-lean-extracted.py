#!/usr/bin/env python3
"""Verify Aeneas-extracted Lean 4 code and proofs: zero opaque axioms, zero sorryAx."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "proofs" / "lean4-extracted"
EXTRACTED_FILE = PKG_DIR / "Extracted" / "EnclaveVerifiedCore.lean"
PROOFS_DIR = PKG_DIR / "Proofs"

ALLOWED_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}

THEOREMS = [
    "EnclaveExtractedProofs.label_leq_refl",
    "EnclaveExtractedProofs.label_leq_antisymm",
    "EnclaveExtractedProofs.label_leq_trans",
    "EnclaveExtractedProofs.label_join_comm",
    "EnclaveExtractedProofs.label_join_idem",
    "EnclaveExtractedProofs.label_join_assoc",
    "EnclaveExtractedProofs.biba_rejects_t3_in_ast_slot",
    "EnclaveExtractedProofs.biba_allows_bound_literal",
    "EnclaveExtractedProofs.bell_lapadula_no_write_down",
    "EnclaveExtractedProofs.flow_gate_total",
    "EnclaveExtractedProofs.flow_gate_ok_updates_state",
    "EnclaveExtractedProofs.flow_gate_err_fails_closed",
    "EnclaveExtractedProofs.flow_gate_quarantine_absorbing",
    "EnclaveExtractedProofs.flow_gate_l3_yank_reattest_failed",
    "EnclaveExtractedProofs.flow_gate_sleep_or_lock_wipes_exec",
    "EnclaveExtractedProofs.flow_gate_sleep_or_lock_wipes_sealed",
    "EnclaveExtractedProofs.custody_total",
    "EnclaveExtractedProofs.custody_preserves_profile",
    "EnclaveExtractedProofs.custody_ok_updates_state",
    "EnclaveExtractedProofs.custody_err_preserves_state",
    "EnclaveExtractedProofs.custody_l3_yank_freezes_without_detok",
    "EnclaveExtractedProofs.custody_l3_yank_reattest_ok_rejected",
    "EnclaveExtractedProofs.custody_l2_sleep_closes_a3_window",
    "EnclaveExtractedProofs.custody_l2_sleep_closes_a4_window",
    "EnclaveExtractedProofs.profile_leq_refl",
    "EnclaveExtractedProofs.profile_leq_antisymm",
    "EnclaveExtractedProofs.profile_leq_trans",
    "EnclaveExtractedProofs.profile_max_ge_left",
    "EnclaveExtractedProofs.profile_max_ge_right",
    "EnclaveExtractedProofs.profile_effective_never_downgrades",
    "EnclaveExtractedProofs.qif_pool_cap_l3_c4",
    "EnclaveExtractedProofs.qif_pool_cap_bounded",
    "EnclaveExtractedProofs.qif_admit_total",
    "EnclaveExtractedProofs.qif_admit_rejects_negative",
    "EnclaveExtractedProofs.qif_admit_ok_spec",
]


def check_source_hygiene(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    for idx, line in enumerate(text.splitlines(), 1):
        if re.match(r"^\s*axiom\b", line):
            raise SystemExit(f"FAIL: opaque axiom found at {path}:{idx}: {line}")
        if re.search(r"\b(sorry|admit)\b", line) and not line.lstrip().startswith("--"):
            raise SystemExit(f"FAIL: sorry/admit found at {path}:{idx}: {line}")


def main() -> int:
    if not EXTRACTED_FILE.is_file():
        raise SystemExit(f"FAIL: missing {EXTRACTED_FILE}")
    check_source_hygiene(EXTRACTED_FILE)
    for pf in sorted(PROOFS_DIR.glob("*.lean")):
        check_source_hygiene(pf)

    subprocess.run(["lake", "build"], cwd=PKG_DIR, check=True)

    probe = "import Proofs\n" + "\n".join(f"#print axioms {thm}" for thm in THEOREMS) + "\n"
    res = subprocess.run(
        ["lake", "env", "lean", "--stdin"],
        cwd=PKG_DIR,
        input=probe,
        text=True,
        capture_output=True,
        check=True,
    )
    output = res.stdout + "\n" + res.stderr
    for line in output.splitlines():
        m = re.search(r"depends on axioms:\s*\[([^\]]*)\]", line)
        if m:
            axioms = {a.strip() for a in m.group(1).split(",") if a.strip()}
            unexpected = axioms - ALLOWED_AXIOMS
            if unexpected:
                raise SystemExit(f"FAIL: unexpected axioms {sorted(unexpected)} in: {line}")
        if "does not depend on any axioms" in line or "depends on axioms:" in line:
            continue
        if "error:" in line:
            raise SystemExit(f"FAIL: lean error during axiom audit: {line}")

    print(f"OK: {len(THEOREMS)} extracted theorems verified with 0 opaque/custom axioms.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
