"""Prevent absent phases, deleted obligations and fixture-only release success."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("release_gate", Path(__file__).resolve().parents[1] / "release-readiness.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.rows = [{"requirement_id": name, "disposition": "NOT_ASSESSED"} for name in ["A", "B"]]
        self.scope = {"status": "APPROVED", "contract": "scope.md", "profiles": ["L2"],
                      "selected_obligations": ["A"], "excluded_obligations": {"B": "Future feature excluded by the recorded contract"}}
        self.coverage = {"assessments": {"A": {"status": "PASS", "checks": ["check.json"]}}}
        self.reports = {phase: {"exit_code": 0} for phase in gate.MANIFESTS}

    def coverage_status(self):
        return gate.coverage_status(self.rows, self.coverage, self.scope, {"check.json"})

    def test_all_selected_evidence_is_required_for_positive_control(self):
        status = self.coverage_status()
        self.assertEqual(gate.aggregate(self.reports, [], status)[0], 0)
        self.coverage["assessments"].clear()
        self.assertEqual(gate.aggregate(self.reports, [], self.coverage_status())[0], 1)

    def test_predecessor_failure_or_missing_phase_never_passes(self):
        for code in [1, 2]:
            self.reports["phase1"]["exit_code"] = code
            actual, report = gate.aggregate(self.reports, [], self.coverage_status())
            self.assertEqual(actual, code)
            self.assertFalse(report["ready"])
        del self.reports["phase1"]
        self.assertEqual(gate.aggregate(self.reports, [], self.coverage_status())[0], 2)

    def test_omitted_duplicate_and_invalid_gate_inventory_is_invalid(self):
        manifest = {"schema": 1, "required_acceptance": [{"id": name, "status": "BLOCKED"} for name in gate.REQUIRED]}
        self.assertEqual(gate.inventory_errors(manifest), [])
        for mutate in [lambda m: m["required_acceptance"].clear(),
                       lambda m: m["required_acceptance"].append(m["required_acceptance"][0]),
                       lambda m: m["required_acceptance"][0].update(status="SKIPPED")]:
            changed = copy.deepcopy(manifest)
            mutate(changed)
            self.assertTrue(gate.inventory_errors(changed))

    def test_unknown_scope_and_legacy_passes_cannot_clear_coverage(self):
        self.scope["status"] = "UNAPPROVED"
        self.rows[0]["disposition"] = "IMPLEMENTED_EVIDENCED"
        self.assertEqual(gate.aggregate(self.reports, [], self.coverage_status())[0], 1)
        self.scope["status"] = "APPROVED"
        self.scope["excluded_obligations"].clear()
        self.assertIn("UNMAPPED_SCOPE_REQUIREMENTS", self.coverage_status()["errors"])

    def test_deleted_predecessor_inventory_cannot_be_promoted(self):
        for required in gate.PREDECESSOR_REQUIRED.values():
            manifest = {"schema": 1, "required_acceptance": [{"id": name, "status": "PASS"} for name in required]}
            self.assertFalse(gate.inventory_errors(manifest, required))
            manifest["required_acceptance"].pop()
            self.assertTrue(gate.inventory_errors(manifest, required))

    def test_evidence_free_pass_and_unknown_or_duplicate_requirements_are_invalid(self):
        self.coverage["assessments"]["A"]["checks"] = []
        self.assertIn("UNVERIFIED_REQUIREMENT: A", self.coverage_status()["errors"])
        self.scope["selected_obligations"].append("UNKNOWN")
        self.assertIn("UNKNOWN_REQUIREMENT", self.coverage_status()["errors"])
        self.rows.append(self.rows[0])
        self.assertIn("EMPTY_OR_DUPLICATE_MATRIX", self.coverage_status()["errors"])


if __name__ == "__main__":
    unittest.main()
