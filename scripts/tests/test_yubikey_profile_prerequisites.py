"""Static plan tests; no native/device/compiler/installed execution."""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/yubikey-profile-prerequisites.py"
SPEC = importlib.util.spec_from_file_location("yubikey_profile_prerequisites", SCRIPT)
PREREQUISITES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PREREQUISITES)


class ProfilePrerequisites(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.baseline = PREREQUISITES.build_report(ROOT)

    def fixture(self, directory):
        repo = Path(directory) / "checkout"
        for name in PREREQUISITES.SOURCE_PINS:
            destination = repo / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, destination)
        return repo

    def test_exact_twelve_cells_keep_no_key_paths_and_inherited_factors(self):
        report = self.baseline
        self.assertEqual(report["status"], "PREPARED")
        expected = {
            ("L1", "A1"): {"SEP_WORKLOAD_KEY"},
            ("L1", "A2"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI"},
            ("L1", "A3"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI"},
            ("L1", "A4"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "OIDC_STEP_UP"},
            ("L2", "A1"): {"SEP_WORKLOAD_KEY"},
            ("L2", "A2"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI"},
            ("L2", "A3"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "YUBIKEY_UP"},
            ("L2", "A4"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "YUBIKEY_UP", "OIDC_STEP_UP"},
            ("L3", "A1"): {"SEP_WORKLOAD_KEY", "YUBIKEY_PRESENT"},
            ("L3", "A2"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "YUBIKEY_PRESENT"},
            ("L3", "A3"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "YUBIKEY_PRESENT", "YUBIKEY_UP", "YUBIKEY_PIN_UV", "ZK_EGRESS_GATE"},
            ("L3", "A4"): {"SEP_WORKLOAD_KEY", "TOUCH_ID_COREAUTHUI", "YUBIKEY_PRESENT", "YUBIKEY_UP", "YUBIKEY_PIN_UV", "ZK_EGRESS_GATE", "OIDC_STEP_UP"},
        }
        self.assertEqual(len(report["cells"]), len(expected))
        seen = set()
        for cell in report["cells"]:
            identity = cell["profile"], cell["action"]
            self.assertNotIn(identity, seen)
            seen.add(identity)
            self.assertEqual(cell["required_factors"], sorted(expected[identity]))
            key = identity[0] == "L3" or (identity[0] == "L2" and identity[1] in ("A3", "A4"))
            self.assertEqual(cell["external_key_required"], key)
            self.assertEqual(cell["external_key"]["status"], "BLOCKED" if key else "NOT_REQUIRED")
            self.assertEqual(cell["software"]["status"], "PREPARED")
            self.assertEqual(cell["org_root_additional_factors"], ["KOFN_ED25519_QUORUM"]
                             if identity[0] != "L1" and identity[1] == "A4" else [])
        self.assertEqual(seen, set(expected))

    def test_no_prepared_plan_or_platform_becomes_live_authority(self):
        self.assertEqual(self.baseline["physical_preference"], "TEST_LATER")
        self.assertEqual(self.baseline["qualification"], "NOT_ESTABLISHED")
        self.assertFalse(self.baseline["checkpoint_reference"]["current_git_or_tag_identity_observed"])
        self.assertEqual(self.baseline["native_platform"]["status"], "BLOCKED")
        for cell in self.baseline["cells"]:
            for gate in ("physical", "authority", "startup"):
                self.assertEqual(cell[gate]["status"], "BLOCKED")
            self.assertEqual(cell["pin_policy"], "SECURE_EXISTING_PIN_WHEN_REQUIRED"
                             if cell["profile"] == "L3" else "NO_TYPED_FIDO2_PIN")
        routes = {cell["profile"]: cell["startup"]["route"] for cell in self.baseline["cells"]}
        self.assertEqual(len(set(routes.values())), 3)
        with mock.patch.object(PREREQUISITES.sys, "platform", "darwin"):
            native_report = PREREQUISITES.build_report(ROOT)
        self.assertEqual(native_report["native_platform"]["status"], "BLOCKED")
        self.assertTrue(all(cell["authority"]["status"] == "BLOCKED"
                            for cell in native_report["cells"]))

    def test_selection_is_closed_nonempty_duplicate_free_and_canonical(self):
        for profiles, actions in [([], ["A1"]), (["L1"], []), (["L1", "L1"], ["A1"]),
                                  (["l1"], ["A1"]), (["L4"], ["A1"]), (["L1"], ["A5"]),
                                  (["L1"], ["A1", "A1"]), ([1], ["A1"])]:
            with self.subTest(profiles=profiles, actions=actions), self.assertRaises(ValueError):
                PREREQUISITES.build_report(ROOT, profiles, actions)
        report = PREREQUISITES.build_report(ROOT, ("L2", "L1"), ("A2", "A1"))
        self.assertEqual(report["profiles"], ["L1", "L2"])
        self.assertEqual(report["actions"], ["A1", "A2"])
        self.assertEqual(len(report["cells"]), 4)
        self.assertTrue(all(not cell["external_key_required"] for cell in report["cells"]))

    def test_changed_policy_cannot_keep_prepared_or_relax_authority(self):
        with tempfile.TemporaryDirectory(prefix="yubikey-prereq-") as directory:
            repo = self.fixture(directory)
            path = repo / "crates/enclave-custody-vaultd/src/factors.rs"
            path.write_bytes(path.read_bytes() + b"\n// changed source\n")
            report = PREREQUISITES.build_report(repo)
            self.assertEqual(report["status"], "BLOCKED")
            self.assertEqual([item["reason"] for item in report["source_checks"]
                              if item["status"] == "BLOCKED"], ["SOURCE_CHANGED_REVIEW_REQUIRED"])
            self.assertTrue(all(cell["software"]["status"] == "BLOCKED" for cell in report["cells"]))
            self.assertTrue(all(cell["authority"]["status"] == "BLOCKED" for cell in report["cells"]))

    def test_missing_symlink_parent_symlink_and_nonregular_source_refuse(self):
        with tempfile.TemporaryDirectory(prefix="yubikey-prereq-") as directory:
            repo = self.fixture(directory)
            name = "crates/enclave-core/src/profile.rs"
            path = repo / name
            original = path.read_bytes()
            path.unlink()
            self.assertEqual(PREREQUISITES.build_report(repo)["status"], "BLOCKED")
            external = Path(directory) / "external"
            external.write_bytes(original)
            path.symlink_to(external)
            self.assertEqual(PREREQUISITES.build_report(repo)["status"], "BLOCKED")
            path.unlink()
            os.mkfifo(path)
            self.assertEqual(PREREQUISITES.build_report(repo)["status"], "BLOCKED")
            path.unlink()
            path.write_bytes(original)
            parent = path.parent
            moved = parent.with_name("source-original")
            parent.rename(moved)
            parent.symlink_to(moved, target_is_directory=True)
            self.assertEqual(PREREQUISITES.build_report(repo)["status"], "BLOCKED")

    def test_oversize_and_changed_during_read_are_blocked(self):
        with tempfile.TemporaryDirectory(prefix="yubikey-prereq-") as directory:
            repo = self.fixture(directory)
            path = repo / "crates/enclave-core/src/profile.rs"
            path.write_bytes(b"x" * (PREREQUISITES.MAX_SOURCE_BYTES + 1))
            report = PREREQUISITES.build_report(repo)
            self.assertEqual(report["status"], "BLOCKED")
        original_read = os.read
        def changed_read(fd, size):
            body = original_read(fd, size)
            return body[:-1] if body else body
        with mock.patch.object(PREREQUISITES.os, "read", side_effect=changed_read):
            report = PREREQUISITES.build_report(ROOT)
        self.assertEqual(report["status"], "BLOCKED")

    def test_report_never_spawns_connects_or_changes_checkout(self):
        with tempfile.TemporaryDirectory(prefix="yubikey-prereq-") as directory:
            repo = self.fixture(directory)
            def snapshot():
                return {str(path.relative_to(repo)): (path.stat().st_mode,
                        hashlib.sha256(path.read_bytes()).hexdigest())
                        for path in repo.rglob("*") if path.is_file()}
            before = snapshot()
            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("spawn")), \
                    mock.patch.object(socket, "socket", side_effect=AssertionError("socket")), \
                    mock.patch.object(os, "system", side_effect=AssertionError("system")):
                report = PREREQUISITES.build_report(repo)
            self.assertEqual(snapshot(), before)
            self.assertEqual(report["status"], "PREPARED")
            self.assertTrue(report["effects"]["source_reads_only"])
            self.assertTrue(all(value == 0 for key, value in report["effects"].items()
                                if key != "source_reads_only"))

    def test_all_hardware_modes_deferred_and_never_executable(self):
        modes = self.baseline["hardware_modes"]
        self.assertEqual({mode["mode"] for mode in modes}, {
            "diagnostic", "touchid-diagnostic", "selection-diagnostic", "enrollment-begin",
            "enrollment-activate", "enrollment-renew", "enroll-and-assert"})
        for mode in modes:
            self.assertEqual(mode["status"], "BLOCKED")
            self.assertEqual(mode["reason"], "TEST_LATER")
            self.assertNotIn("argv", mode)
        harness = next(mode for mode in modes if mode["mode"] == "enroll-and-assert")
        self.assertIn("no secure PIN provider", harness["effects"])
        self.assertEqual(harness["profiles"], ["L3"])
        selection = next(mode for mode in modes if mode["mode"] == "selection-diagnostic")
        self.assertIn("not signed UP/UV", selection["effects"])

    def test_cli_reports_json_and_rejects_authority_or_execution_flags(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = PREREQUISITES.main(["--profile", "L2", "--action", "A1", "--json"])
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["cells"][0]["external_key"]["status"], "NOT_REQUIRED")
        for flag in ("--execute", "--approve", "--physical", "--ignore-source", "--prof"):
            with self.subTest(flag=flag), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as result:
                PREREQUISITES.main([flag])
            self.assertEqual(result.exception.code, 2)
        with tempfile.TemporaryDirectory(prefix="yubikey-prereq-") as directory, \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(PREREQUISITES.main(["--repo", directory, "--json"]), 77)


if __name__ == "__main__":
    unittest.main()
