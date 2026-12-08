"""Evidence gates must reject empty, partial and misleading test output."""
import importlib.util
import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("phase1_readiness", Path(__file__).resolve().parents[1] / "phase1-readiness.py")
readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readiness)


class TestCounts(unittest.TestCase):
    def test_positive_and_owned_child_summary(self):
        child = "test result: ok. 1 passed; 0 failed; 0 ignored;\n"
        outer = "test result: ok. 8 passed; 0 failed; 0 ignored;\n"
        self.assertTrue(readiness.counts_match(child + outer, 8))
        self.assertFalse(readiness.counts_match(child + outer, 9))

    def test_empty_and_zero_tests_are_not_coverage(self):
        for output in ("", "test result: ok. 0 passed; 0 failed; 0 ignored;"):
            self.assertFalse(readiness.counts_match(output, 1))
            self.assertFalse(readiness.counts_match(output, 0))

    def test_failure_ignored_or_wrong_count_refuses(self):
        for output in ("test result: FAILED. 7 passed; 1 failed; 0 ignored;",
                       "test result: ok. 8 passed; 0 failed; 1 ignored;",
                       "test result: ok. 7 passed; 0 failed; 0 ignored;",
                       "test result: FAILED.\ntest result: ok. 8 passed; 0 failed; 0 ignored;"):
            self.assertFalse(readiness.counts_match(output, 8))


class TestFailureResolution(unittest.TestCase):
    def check_fixture(self, replacements, old_exit=101, replacement_exit=0, gates=None):
        target = Path(__file__).resolve().parents[2] / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="phase1-readiness-test-", dir=target) as folder:
            root = Path(folder)
            records = {"old.json": {"exit_code": old_exit, "source_stable": True},
                       "new.json": {"exit_code": replacement_exit, "source_stable": True}}
            hashes = {}
            for name, record in records.items():
                data = json.dumps(record).encode()
                (root / name).write_bytes(data)
                hashes[name] = hashlib.sha256(data).hexdigest()
            (root / "snapshot.json").write_text(json.dumps({"source_sha256": {}, "evidence_sha256": hashes}))
            (root / "acceptance.json").write_text(json.dumps({"snapshot": "snapshot.json", "portable_checks": ["new.json"],
                "required_acceptance": gates or [], "resolved_failures": {"old.json": replacements}}))
            output = io.StringIO()
            with patch.multiple(readiness, ROOT=root, PACKAGE=root), contextlib.redirect_stdout(output):
                result = readiness.main()
            return result, json.loads(output.getvalue())

    def test_resolution_retains_failure_and_requires_passing_replacement(self):
        result, report = self.check_fixture(["new.json"])
        self.assertEqual(result, 0)
        self.assertEqual(report["resolved_failures"], 1)

    def test_resolution_without_successful_replacement_is_invalid(self):
        for replacements in ([], ["missing.json"], ["old.json"]):
            with self.subTest(replacements=replacements):
                result, report = self.check_fixture(replacements)
                self.assertEqual(result, 2)
                self.assertEqual(report["status"], "INVALID_EVIDENCE")
        self.assertEqual(self.check_fixture(["new.json"], replacement_exit=101)[0], 2)
        self.assertEqual(self.check_fixture(["new.json"], old_exit=0)[0], 2)

    def test_pass_gate_requires_validated_check_references(self):
        for references in (None, [], ["missing.json"], ["old.json"]):
            gate = {"id": "bounded-fixture", "status": "PASS", "checks": references}
            self.assertEqual(self.check_fixture(["new.json"], gates=[gate])[0], 2)
        gate = {"id": "bounded-fixture", "status": "PASS", "checks": ["new.json"]}
        self.assertEqual(self.check_fixture(["new.json"], gates=[gate])[0], 0)


if __name__ == "__main__":
    unittest.main()
