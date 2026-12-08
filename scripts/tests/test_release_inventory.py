"""Approved profile/tree pins, including changes that preserve file length."""
import copy
import importlib.util
from pathlib import Path
import os
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("inventory_gate", ROOT / "scripts/release-readiness.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class PackageInventoryTests(unittest.TestCase):
    def setUp(self):
        (ROOT / "target").mkdir(exist_ok=True)
        self.folder = tempfile.TemporaryDirectory(prefix="closure-inventory-", dir=ROOT / "target")
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        (self.root / "bin").mkdir()
        (self.root / "bin/cli").write_bytes(b"approved")
        (self.root / "bin/cli").chmod(0o755)
        self.scope = {"status": "APPROVED", "profiles": ["L2"],
                      "package_artifacts": {"L2": gate.distribution_inventory(self.root)}}

    def status(self, profile="L2"):
        return gate.package_status(self.scope, profile, self.root)

    def test_exact_profile_tree_and_modes_positive(self):
        self.assertTrue(self.status()["eligible"])
        self.assertEqual(self.scope["package_artifacts"]["L2"]["bin/cli"]["mode"], 0o755)

    def test_scope_and_profile_are_both_required(self):
        self.assertFalse(self.status("L3")["eligible"])
        self.scope["status"] = "UNAPPROVED"
        self.assertIn("PACKAGE_PROFILE_NOT_APPROVED", self.status()["reasons"])
        self.scope["status"] = "APPROVED"
        del self.scope["package_artifacts"]
        self.assertIn("MISSING_APPROVED_PACKAGE_INVENTORY", self.status()["reasons"])

    def test_changed_bytes_modes_and_extra_files_are_rejected(self):
        path = self.root / "bin/cli"
        path.write_bytes(b"tampered")
        self.assertFalse(self.status()["eligible"])
        path.write_bytes(b"approved")
        path.chmod(0o644)
        self.assertFalse(self.status()["eligible"])
        path.chmod(0o755)
        (self.root / "extra").write_text("unapproved")
        self.assertFalse(self.status()["eligible"])

    def test_links_devices_and_empty_tree_are_not_approved(self):
        link = self.root / "link"
        link.symlink_to("bin")
        self.assertFalse(self.status()["eligible"])
        link.unlink()
        os.mkfifo(self.root / "fifo")
        self.assertFalse(self.status()["eligible"])
        (self.root / "fifo").unlink()
        (self.root / "bin/cli").unlink()
        (self.root / "bin").rmdir()
        self.assertFalse(self.status()["eligible"])

    def test_noncanonical_or_malformed_approved_pins_are_rejected(self):
        original = copy.deepcopy(self.scope)
        for invalid in ["../cli", "/cli", "bin/../cli", "bin//cli", "./bin/cli"]:
            self.scope = copy.deepcopy(original)
            pins = self.scope["package_artifacts"]["L2"]
            pins[invalid] = pins.pop("bin/cli")
            self.assertIn("INVALID_APPROVED_PACKAGE_INVENTORY", self.status()["reasons"])
        for field, value in [("mode", True), ("mode", 0o4755), ("sha256", "bad")]:
            self.scope = copy.deepcopy(original)
            self.scope["package_artifacts"]["L2"]["bin/cli"][field] = value
            self.assertFalse(self.status()["eligible"])

    def test_one_profiles_pins_never_authorize_another(self):
        self.scope["profiles"].append("L3")
        self.assertFalse(self.status("L3")["eligible"])
        self.scope["package_artifacts"]["L3"] = copy.deepcopy(self.scope["package_artifacts"]["L2"])
        self.assertTrue(self.status("L3")["eligible"])


if __name__ == "__main__":
    unittest.main()
