"""Actual package shell, inert signing tools, private payload/authority fixtures.

The gate is stubbed only to test shell admission/control flow. Real evidence
semantics have separate aggregate tests; no installation or signing occurs.
"""
import os
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class ReleasePackageGateTests(unittest.TestCase):
    def exercise(self, gate_exit, unsigned=False, profile="L2", approved_profile=None, race=False):
        target = ROOT / "target"
        target.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="phase36-package-", dir=target) as folder:
            root = Path(folder)
            for relative in ["packaging/pkg", "packaging/macos", "scripts", "host-tools", "dist/bin", "dist/launchd", "dist/EnclaveCustody.app", "dist/tuf/repo"]:
                (root / relative).mkdir(parents=True, exist_ok=True)
            for relative in ["packaging/pkg/build-pkg.sh", "packaging/macos/public-trust.sh"]:
                shutil.copy2(ROOT / relative, root / relative)
            log = root / "calls"
            if gate_exit is not None:
                (root / "scripts/release-readiness.py").write_text(
                    "from pathlib import Path\nimport sys\n"
                    f"assert sys.argv[1:] == ['--package-profile', {profile!r}, '--distribution', {str(root / 'dist')!r}]\n"
                    f"Path({str(log)!r}).write_text('gate:{gate_exit}\\n')\n"
                    f"raise SystemExit({gate_exit})\n")
            for name, body in {
                "uname": "echo Darwin",
                # A successful/unsigned control reaches staging, then stops
                # before any copy, package execution or host modification.
                "mktemp": ('echo stage >> "$PHASE36_PACKAGE_CALLS"\n'
                           'if [ "${PHASE36_PACKAGE_RACE:-0}" = 1 ]; then\n'
                           '  mkdir -m 700 "$PHASE36_PACKAGE_STAGE"\n'
                           '  echo changed > "$depot_DIST/bin/mcp-enclave"\n'
                           '  echo "$PHASE36_PACKAGE_STAGE"\n'
                           'else exit 73; fi'),
                "pkgbuild": 'echo forbidden-pkgbuild >> "$PHASE36_PACKAGE_CALLS"; exit 97',
                "productbuild": 'echo forbidden-productbuild >> "$PHASE36_PACKAGE_CALLS"; exit 97',
            }.items():
                path = root / "host-tools" / name
                path.write_text("#!/bin/sh\n" + body + "\n")
                path.chmod(0o700)
            cli = root / "dist/bin/mcp-enclave"
            cli.write_text("#!/bin/sh\nexit 97\n")
            cli.chmod(0o700)
            for relative in ["codesign-pins.json", "SHA256SUMS", "launchd/provision-accounts.sh"]:
                (root / "dist" / relative).write_text("fixture\n")
            for name in ["root.json", "timestamp.json", "snapshot.json", "targets.json", "enclave-host-config.json", "enclave-policy.cedar.v1.json", "vk_manifest.json", "enclave-distribution-v1.json"]:
                (root / "dist/tuf/repo" / name).write_text("{}\n")
            for relative in ["bin/enclave-apfs-broker", "launchd/com.enterprise.enclave.apfs-broker.plist"]:
                (root / "dist" / relative).write_text("fixture\n")
            if approved_profile is not None:
                spec = importlib.util.spec_from_file_location(
                    "actual_gate", ROOT / "scripts/release-readiness.py")
                gate = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(gate)
                scope = {"status": "APPROVED", "profiles": [approved_profile],
                         "package_artifacts": {approved_profile: gate.distribution_inventory(root / "dist")}}
                (root / "scope.json").write_text(json.dumps(scope))
                (root / "scripts/release-readiness.py").write_text(
                    "import argparse,importlib.util,json\nfrom pathlib import Path\n"
                    f"spec=importlib.util.spec_from_file_location('real_gate',{str(ROOT / 'scripts/release-readiness.py')!r})\n"
                    "gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)\n"
                    "p=argparse.ArgumentParser();p.add_argument('--package-profile');p.add_argument('--distribution');a=p.parse_args()\n"
                    f"scope=json.loads(Path({str(root / 'scope.json')!r}).read_text())\n"
                    "code=0 if gate.package_status(scope,a.package_profile,a.distribution)['eligible'] else 1\n"
                    f"with Path({str(log)!r}).open('a') as output:output.write(f'gate:{{code}}\\n')\n"
                    "raise SystemExit(code)\n")
            output = root / "output"
            env = dict(os.environ, PATH=str(root / "host-tools") + os.pathsep + os.environ["PATH"],
                       depot_DIST=str(root / "dist"), depot_PKG_OUTPUT=str(output),
                       depot_INSTALLER_IDENTITY="inert-test-identity", depot_PKG_PROFILE=profile,
                       PHASE36_PACKAGE_CALLS=str(log), PHASE36_PACKAGE_RACE=str(int(race)),
                       PHASE36_PACKAGE_STAGE=str(root / "stage"))
            command = ["/bin/sh",
                       str(root / "packaging/pkg/build-pkg.sh"), "--dry-run"]
            if unsigned:
                command.append("--unsigned-development")
            result = subprocess.run(
                command, env=env, capture_output=True, text=True, timeout=10)
            return result, log.read_text().splitlines() if log.exists() else [], output.exists()

    def test_incomplete_invalid_or_missing_gate_refuses_before_staging(self):
        for code in [1, 2, None]:
            with self.subTest(code=code):
                result, calls, output = self.exercise(code)
                self.assertEqual(result.returncode, 20,
                                 result.stdout + result.stderr)
                self.assertIn(
                    "release acceptance incomplete or invalid", result.stderr)
                self.assertNotIn("stage", calls)
                self.assertFalse(output)

    def test_valid_evidence_control_reaches_only_inert_staging_stop(self):
        result, calls, output = self.exercise(0)
        self.assertEqual(result.returncode, 73, result.stdout + result.stderr)
        self.assertEqual(calls, ["gate:0", "stage"])
        self.assertTrue(output)

    def test_explicit_unsigned_development_preserves_existing_fixture_route(self):
        result, calls, output = self.exercise(1, unsigned=True)
        self.assertEqual(result.returncode, 73, result.stdout + result.stderr)
        self.assertEqual(calls, ["stage"])
        self.assertTrue(output)

    def test_actual_profile_policy_refuses_l3_for_l1_only_approval(self):
        result, calls, output = self.exercise(
            0, profile="L3", approved_profile="L1")
        self.assertEqual(result.returncode, 20, result.stdout + result.stderr)
        self.assertEqual(calls, ["gate:1"])
        self.assertFalse(output)
        result, calls, _ = self.exercise(0, approved_profile="L2")
        self.assertEqual(result.returncode, 73)
        self.assertEqual(calls, ["gate:0", "stage"])

    def test_changed_input_after_admission_refuses_private_stage(self):
        result, calls, _ = self.exercise(0, approved_profile="L2", race=True)
        self.assertEqual(result.returncode, 20, result.stdout + result.stderr)
        self.assertIn("staged distribution differs", result.stderr)
        self.assertEqual(calls, ["gate:0", "stage", "gate:1"])


if __name__ == "__main__":
    unittest.main()
