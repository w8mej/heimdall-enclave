"""Mutation regressions for documentation integrity, not a proof verifier."""
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[2]
SPEC = importlib.util.spec_from_file_location(
    "backlog_checker", FOLDER / "check-backlog.py")
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


class BacklogChecks(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="depot-backlog-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.folder = self.root / FOLDER.relative_to(ROOT)
        catalog = json.loads((FOLDER / "catalog.json").read_text())
        baseline = json.loads((FOLDER / catalog["baseline"]).read_text())
        paths = set(baseline["files_sha256"])
        paths.update(str(p.relative_to(ROOT))
                     for p in FOLDER.iterdir() if p.is_file())
        # Cargo manifest discovery and link targets are part of the real checker.
        paths.update(str(p.relative_to(ROOT)) for parent in ("crates", "services")
                     for p in (ROOT / parent).glob("*/Cargo.toml"))
        docs = list(FOLDER.glob("*.md")) + [ROOT / "proofs/lean4/COVERAGE.md",
                                            ROOT / "docs/formal/lean4-coverage-ticket.md"]
        for doc in docs:
            for candidate in re.findall(r"`([^`\n]+)`", doc.read_text()):
                if not candidate.startswith(("crates/", "services/", "proofs/", "scripts/", "tools/", "docs/")):
                    continue
                source = ROOT / candidate
                if source.is_dir():
                    (self.root / source.relative_to(ROOT)
                     ).mkdir(parents=True, exist_ok=True)
                elif source.is_file():
                    paths.add(str(source.relative_to(ROOT)))
            for target in re.findall(r"\[[^\]]+\]\(([^)]+)\)", doc.read_text()):
                if "://" in target or target.startswith("#"):
                    continue
                source = (doc.parent / target.split("#", 1)[0]).resolve()
                relative = source.relative_to(ROOT)
                if source.is_dir():
                    (self.root / relative).mkdir(parents=True, exist_ok=True)
                else:
                    paths.add(str(relative))
        for path in paths:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / path, target)
        self.assertEqual(CHECKER.check(self.folder)["status"], "PASS",
                         "Every mutation must begin from a passing fixture")

    def change_json(self, filename, mutate):
        path = self.folder / filename
        data = json.loads(path.read_text())
        mutate(data)
        path.write_text(json.dumps(data))

    def reject(self):
        with self.assertRaises((AssertionError, KeyError, FileNotFoundError)):
            CHECKER.check(self.folder)

    def test_reviewed_snapshot_passes(self):
        """The actual checker accepts the complete reconciled snapshot."""
        self.assertEqual(CHECKER.check(self.folder)["status"], "PASS")

    def test_changed_rust_invalidates_review(self):
        """A source edit cannot reuse the current correspondence review."""
        path = self.root / "crates/enclave-swarm-syncd/src/service.rs"
        path.write_text(path.read_text() + "\n// unreviewed change\n")
        self.reject()

    def test_removed_profile_is_rejected(self):
        """Every transport slice must account for L1, L2 and L3."""
        self.change_json("transport-mapping.json",
                         lambda d: d["slices"][0]["profiles"].pop("L2"))
        self.reject()

    def test_removed_slice_is_rejected(self):
        """The transport map cannot shrink to omit an obligation."""
        self.change_json("transport-mapping.json", lambda d: d["slices"].pop())
        self.reject()

    def test_guard_slice_cannot_claim_full_source_closure(self):
        self.change_json("transport-mapping.json",
                         lambda d: d["bounded_guard_increment"]["slices"][0].update(status="FULL_SOURCE_PROVED"))
        self.reject()

    def test_unearned_source_closure_is_rejected(self):
        """A documentation change cannot upgrade a partial model to closure."""
        self.change_json("transport-mapping.json",
                         lambda d: d["slices"][0].update(status="CLOSED"))
        self.reject()

    def test_missing_theorem_is_rejected(self):
        """The map must refer to a current reviewed theorem, not a proposed name."""
        self.change_json("transport-mapping.json", lambda d: d["slices"][0]["theorems"].append(
            "Enclave.TransportAdmission.nonexistent"))
        self.reject()

    def test_changed_model_is_rejected(self):
        """Current definitions remain bound to the separately reviewed gate manifest."""
        path = self.root / "proofs/lean4/Enclave/TransportClosure.lean"
        source = path.read_text()
        changed = source.replace("main ∈ targets", "True", 1)
        self.assertNotEqual(changed, source)
        path.write_text(changed)
        self.reject()

    def test_removed_test_import_is_rejected(self):
        """Unimported positive/hostile examples cannot masquerade as gate coverage."""
        path = self.root / "proofs/lean4/Test.lean"
        path.write_text(path.read_text().replace(
            "import Test.TransportClosureTest", "-- removed"))
        self.reject()

    def test_stale_feature_reference_is_rejected(self):
        """A stale requirement quotation must fail rather than silently remap."""
        self.change_json("transport-mapping.json",
                         lambda d: d["slices"][0]["requirements"][0].update(text="obsolete contract"))
        self.reject()

    def test_removed_exact_main_contract_is_rejected(self):
        """The imported older dossier cannot erase main's bounded task contract."""
        path = self.folder / "10-artifact-admission.md"
        text = path.read_text()
        start = text.index("## L4G-10C:")
        end = text.index("## Closure and dependencies", start)
        path.write_text(text[:start] + text[end:])
        self.reject()

    def test_dependency_cycle_is_rejected(self):
        """Conditional or ordinary dependency cycles fail the actual checker."""
        self.change_json("catalog.json", lambda d: d["tasks"][0]["depends_on"].append(
            d["tasks"][0]["id"]))
        self.reject()

    def test_false_area_closure_is_rejected(self):
        """The imported original areas remain open."""
        self.change_json("catalog.json", lambda d: d.update(
            fully_closed_original_areas=1))
        self.reject()

    def test_obsolete_ignored_f66_command_is_rejected(self):
        """Historical ignored filtering would silently execute zero repaired cases."""
        def mutate(data):
            task = next(row for row in data["tasks"] if row["id"] == "L4G-05A")
            task["existing_regression_commands"][0] += " --ignored"
        self.change_json("contracts.json", mutate)
        self.reject()

    def test_optimized_python_cannot_bypass_integrity_checks(self):
        """Python -O must fail instead of stripping the checker's assertions."""
        result = subprocess.run([sys.executable, "-B", "-O", str(self.folder / "check-backlog.py")],
                                capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("do not use Python -O", result.stderr)


if __name__ == "__main__":
    unittest.main()
