"""Accounting and containment checks; no compiler, native or hardware execution."""
import copy
from contextlib import contextmanager
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.dont_write_bytecode = True
SPEC = importlib.util.spec_from_file_location(
    "yubikey_profile_tests", Path(__file__).resolve().parents[1] / "yubikey-profile-tests.py")
workflow = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(workflow)

S = "SEP_WORKLOAD_KEY"
T = "TOUCH_ID_COREAUTHUI"
P = "YUBIKEY_PRESENT"
U = "YUBIKEY_UP"
V = "YUBIKEY_PIN_UV"
Z = "ZK_EGRESS_GATE"
I = "OIDC_STEP_UP"
EXPECTED = {
    ("L1", "A1"): [S], ("L1", "A2"): [S, T],
    ("L1", "A3"): [S, T], ("L1", "A4"): [S, T, I],
    ("L2", "A1"): [S], ("L2", "A2"): [S, T],
    ("L2", "A3"): [S, T, U], ("L2", "A4"): [S, T, U, I],
    ("L3", "A1"): [S, P], ("L3", "A2"): [S, T, P],
    ("L3", "A3"): [S, T, P, U, V, Z], ("L3", "A4"): [S, T, P, U, V, Z, I],
}


def prerequisites(profiles=workflow.PROFILES, actions=workflow.ACTIONS):
    cells = []
    for p in profiles:
        for a in actions:
            factors = sorted(EXPECTED[p, a])
            key = any(f.startswith("YUBIKEY_") for f in factors)
            cells.append({"profile": p, "action": a, "required_factors": factors,
                          "org_root_additional_factors": ["KOFN_ED25519_QUORUM"] if p != "L1" and a == "A4" else [],
                          "pin_policy": "SECURE_EXISTING_PIN_WHEN_REQUIRED" if p == "L3" else "NO_TYPED_FIDO2_PIN",
                          "external_key_required": key,
                          "external_key": {"status": "BLOCKED" if key else "NOT_REQUIRED"},
                          "physical": {"status": "BLOCKED"}, "authority": {"status": "BLOCKED"},
                          "startup": {"status": "BLOCKED"}})
    return {"schema": 1, "mode": "prepare", "status": "PREPARED", "profiles": list(profiles),
            "actions": list(actions), "cells": cells}


def run_report():
    return {"mode": "software", "profiles": list(workflow.PROFILES), "actions": list(workflow.ACTIONS),
            "selected_tests": workflow.selected_tests(workflow.PROFILES, workflow.ACTIONS),
            "test_results": [], "errors": [], "cells": prerequisites()["cells"],
            "production_check": {"status": "PASS", "features": [], "simulation": False}}


def passing_output(name="software_l1_a1"):
    return (f"\nrunning 1 test\ntest {name} ... ok\n\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 19 filtered out; finished in 0.01s\n")


class ProfileWorkflowTests(unittest.TestCase):
    def test_twelve_factor_cells_preserve_oidc_uv_and_no_key_floors(self):
        report = prerequisites()
        cells = workflow.validate_prerequisites(report, workflow.PROFILES, workflow.ACTIONS)
        self.assertEqual(len(cells), 12)
        for pair, expected in EXPECTED.items():
            self.assertEqual(workflow.expected_factors(*pair), sorted(expected))
        for cell in cells:
            if cell["profile"] != "L3" and cell["action"] in ("A1", "A2"):
                self.assertFalse(cell["external_key_required"])
                self.assertEqual(cell["external_key"]["status"], "NOT_REQUIRED")
        cells[0]["required_factors"].clear()
        self.assertEqual(report["cells"][0]["required_factors"], [S])

    def test_prerequisite_import_contract_matches_actual_static_provider(self):
        repo = Path(__file__).resolve().parents[2]
        actual = workflow.load_prerequisites(repo, workflow.PROFILES, workflow.ACTIONS)
        self.assertEqual(len(actual["cells"]), 12)
        self.assertTrue(all(c["physical"]["status"] == "BLOCKED" for c in actual["cells"]))

    def test_missing_duplicate_unknown_or_weakened_cells_refuse(self):
        mutations = (
            lambda r: r["cells"].pop(),
            lambda r: r["cells"].__setitem__(1, copy.deepcopy(r["cells"][0])),
            lambda r: r["cells"][0].update(profile="L0"),
            lambda r: r["cells"][-1]["required_factors"].remove(I),
            lambda r: r["cells"][-1]["required_factors"].remove(V),
            lambda r: r["cells"][0].update(pin_policy="SECURE_EXISTING_PIN_WHEN_REQUIRED"),
            lambda r: r["cells"][0]["external_key"].update(status="BLOCKED"),
            lambda r: r["cells"][-1].update(org_root_additional_factors=[]),
            lambda r: r["cells"][0]["physical"].update(status="PASS"),
            lambda r: r["cells"][0]["authority"].update(status="PASS"),
            lambda r: r["cells"][0]["startup"].update(status="PASS"),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                report = prerequisites()
                mutate(report)
                with self.assertRaises(workflow.Refusal):
                    workflow.validate_prerequisites(report, workflow.PROFILES, workflow.ACTIONS)

    def test_exact_selected_inventory_and_scoped_related_negatives(self):
        names = workflow.selected_tests(workflow.PROFILES, workflow.ACTIONS)
        self.assertEqual(len(names), 20)
        self.assertEqual(len(set(names)), 20)
        for p, a in EXPECTED:
            self.assertIn(f"software_{p.lower()}_{a.lower()}", names)
        self.assertEqual(workflow.selected_tests(("L1",), ("A1",)), ["software_l1_a1"])
        l2 = workflow.selected_tests(("L2",), ("A3",))
        self.assertEqual(l2, ["software_l2_a3", "software_l2_critical_actions_never_read_pin"])
        self.assertTrue(all("l3" not in name for name in l2))

    def test_list_rejects_empty_duplicate_summary_mismatch_and_unreviewed_output(self):
        self.assertEqual(workflow.parse_listing("one: test\ntwo: test\n\n2 tests, 0 benchmarks\n"), ["one", "two"])
        for raw in ("0 tests, 0 benchmarks\n", "one: test\none: test\n2 tests, 0 benchmarks\n",
                    "one: test\n2 tests, 0 benchmarks\n", "one: test\n1 test, 1 benchmark\n",
                    "one: test\n1 test, 0 benchmarks\nsecret extra output\n"):
            with self.subTest(raw=raw), self.assertRaises(workflow.Refusal):
                workflow.parse_listing(raw)

    def test_accounting_refuses_zero_ignored_wrong_duplicate_and_failed_results(self):
        valid = passing_output()
        self.assertTrue(workflow.account_test(valid, "software_l1_a1", 0))
        invalid = (valid.replace("1 passed", "0 passed"), valid.replace("0 ignored", "1 ignored"),
                   valid.replace("software_l1_a1", "software_l2_a1"), valid + valid,
                   valid.replace("... ok", "... ignored"), valid.replace("running 1 test", "running 0 tests"),
                   valid.replace("19 filtered out", "0 filtered out"),
                   "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 20 filtered out; finished in 0.0s\n")
        for raw in invalid:
            with self.subTest(raw=raw):
                self.assertFalse(workflow.account_test(raw, "software_l1_a1", 0))
        self.assertFalse(workflow.account_test(valid, "software_l1_a1", 101))

    def test_whole_matrix_success_never_promotes_physical_or_authority(self):
        report = run_report()
        report["test_results"] = [{"selector": name, "status": "PASS"} for name in report["selected_tests"]]
        self.assertEqual(workflow.finalize(report), 0)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["qualification"], "NOT_ESTABLISHED")
        for cell in report["cells"]:
            self.assertEqual(cell["software"]["status"], "PASS")
            for field in ("physical", "authority", "startup"):
                self.assertEqual(cell[field]["status"], "BLOCKED")

    def test_zero_missing_duplicate_failed_or_source_drift_never_pass(self):
        for condition in ("zero", "missing", "duplicate", "failed", "drift", "missingcell", "missingproduction"):
            report = run_report()
            rows = [{"selector": name, "status": "PASS"} for name in report["selected_tests"]]
            if condition == "zero":
                rows = []
            elif condition == "missing":
                rows.pop()
            elif condition == "duplicate":
                rows[-1] = rows[0]
            elif condition == "failed":
                rows[-1]["status"] = "FAIL"
            elif condition == "drift":
                report["errors"] = ["SOURCE_DRIFT"]
            elif condition == "missingcell":
                report["cells"].pop()
            else:
                report.pop("production_check")
            report["test_results"] = rows
            with self.subTest(condition=condition):
                self.assertNotEqual(workflow.finalize(report), 0)
                self.assertNotEqual(report["status"], "PASS")

    def test_prepare_runs_no_tests_and_preserves_not_run(self):
        report = run_report()
        report["mode"] = "prepare"
        self.assertEqual(workflow.finalize(report), 0)
        self.assertEqual(report["status"], "PREPARED")
        self.assertTrue(all(c["software"]["status"] == "NOT_RUN" for c in report["cells"]))

    def test_local_outputs_refuse_escape_existing_directory_and_symlink_components(self):
        with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as outside:
            repo = Path(directory)
            result = workflow.local_dir(repo, "target/new", exclusive=True)
            sentinel = result / "report.json"
            sentinel.write_text("original")
            with self.assertRaises(workflow.Refusal):
                workflow.local_dir(repo, "target/new", exclusive=True)
            with self.assertRaises(FileExistsError):
                workflow.write_json(sentinel, {})
            self.assertEqual(sentinel.read_text(), "original")
            (repo / "alias").symlink_to(outside, target_is_directory=True)
            for value in ("../escape", outside, "target/../escape", "alias/escaped"):
                with self.subTest(value=value), self.assertRaises((OSError, workflow.Refusal)):
                    workflow.local_dir(repo, value, exclusive=True)
            self.assertFalse((Path(outside) / "escaped").exists())

    def test_regular_input_refuses_symlink_and_fifo_without_blocking(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / "regular"
            path.write_text("actual")
            (root / "link").symlink_to(path)
            os.mkfifo(root / "fifo")
            for path in (root / "link", root / "fifo"):
                with self.assertRaises((OSError, workflow.Refusal)):
                    workflow.file_record(path)

    def test_cargo_config_cannot_install_wrapper_or_inherit_user_config(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            repo = parent / "checkout"
            (repo / ".cargo").mkdir(parents=True)
            home = workflow.local_dir(repo, "target/cache")
            config = repo / ".cargo/config.toml"
            # Model the fixture's complete parent census explicitly. A real
            # repository-local TMPDIR otherwise inherits the host checkout's
            # .cargo config, correctly refusing even this clean fixture.
            # Real configuration bytes and file safety checks remain in use.
            with mock.patch.object(Path, "parents", new_callable=mock.PropertyMock,
                                   return_value=(parent,)):
                config.write_text('[future-incompat-report]\nfrequency = "never"\n')
                workflow.configuration_snapshot(repo, home)
                config.write_text('[build]\nrustc-wrapper = "unreviewed"\n')
                with self.assertRaises(workflow.Refusal):
                    workflow.configuration_snapshot(repo, home)
                config.write_text('[future-incompat-report]\nfrequency = "never"\n')
                (home / "config").write_text("[alias]\n")
                with self.assertRaises(workflow.Refusal):
                    workflow.configuration_snapshot(repo, home)
                (home / "config").unlink()
                (parent / ".cargo").mkdir()
                # Even an inert inherited config is outside the closed policy.
                (parent / ".cargo/config.toml").write_text(config.read_text())
                with self.assertRaisesRegex(workflow.Refusal, "UNSUPPORTED_CARGO_CONFIG"):
                    workflow.configuration_snapshot(repo, home)

    def test_inherited_compiler_credentials_and_library_environment_is_removed(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            with mock.patch.dict(os.environ, {"RUSTFLAGS": "injection", "CARGO_BUILD_RUSTC_WRAPPER": "bad",
                                             "DYLD_INSERT_LIBRARIES": "bad", "TOKEN": "private", "PIN": "private"}):
                env = workflow.software_environment(repo, repo, repo / "cache", repo / "build",
                                                    repo / "tools/cargo", repo / "tools/rustc")
            for key in ("RUSTFLAGS", "CARGO_BUILD_RUSTC_WRAPPER", "DYLD_INSERT_LIBRARIES", "TOKEN", "PIN"):
                self.assertNotIn(key, env)
            self.assertEqual(env["CARGO_NET_OFFLINE"], "true")
            self.assertEqual(env["RUSTC"], str(repo / "tools/rustc"))

    def test_artifact_selection_requires_one_software_target_inside_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            binary = target / "test-binary"
            binary.write_text("fixture only; never executed")
            binary.chmod(0o700)
            artifact = {"reason": "compiler-artifact", "target": {"name": workflow.TARGET, "kind": ["test"]},
                        "profile": {"test": True}, "features": ["simulation", "ctap-emulator"], "executable": str(binary)}
            finished = "\n" + json.dumps({"reason": "build-finished", "success": True})
            self.assertEqual(workflow.built_binary(json.dumps(artifact) + finished, target)[0], binary)
            for mutate in (lambda a: a.update(features=[]), lambda a: a["features"].append("macos-hid"),
                           lambda a: a.update(executable="/tmp/outside-test")):
                changed = copy.deepcopy(artifact)
                mutate(changed)
                with self.assertRaises(workflow.Refusal):
                    workflow.built_binary(json.dumps(changed) + finished, target)
            with self.assertRaises(workflow.Refusal):
                workflow.built_binary(json.dumps(artifact) + "\n" + json.dumps(artifact) + finished, target)

    def test_production_check_requires_actual_normal_library_without_simulation(self):
        repo = Path("/source")
        artifact = {"reason": "compiler-artifact", "target": {"name": "enclave_custody_vaultd", "kind": ["lib"],
                    "src_path": str(repo / "crates/enclave-custody-vaultd/src/lib.rs")},
                    "profile": {"test": False}, "features": []}
        finished = {"reason": "build-finished", "success": True}
        encode = lambda a, b: json.dumps(a) + "\n" + json.dumps(b)
        self.assertEqual(workflow.account_production_check(encode(artifact, finished), repo)["features"], [])
        for mutate in (lambda a: a.update(features=["simulation"]),
                       lambda a: a["profile"].update(test=True),
                       lambda a: a["target"].update(src_path="/other/src/lib.rs")):
            changed = copy.deepcopy(artifact)
            mutate(changed)
            with self.assertRaises(workflow.Refusal):
                workflow.account_production_check(encode(changed, finished), repo)
        for raw in (json.dumps(artifact), encode(artifact, {"reason": "build-finished", "success": False}),
                    "not-json", encode(artifact, finished) + "\n" + json.dumps(finished)):
            with self.assertRaises(workflow.Refusal):
                workflow.account_production_check(raw, repo)

    def test_bounded_python_subprocess_captures_actual_exit_and_timeout(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = workflow.run_command([sys.executable, "-c", "print('observed')"], root, {}, root, "ok", 2)
            self.assertTrue(workflow.successful(command))
            self.assertEqual(workflow.read_log(root, command), "observed\n")
            self.assertEqual(command["process_tree_completion"], "UNKNOWN")
            with (root / command["stdout"]["path"]).open("a") as changed:
                changed.write("late output\n")
            with self.assertRaisesRegex(workflow.Refusal, "OBSERVED_LOG_CHANGED"):
                workflow.read_log(root, command)
            command = workflow.run_command([sys.executable, "-c", "import time; time.sleep(2)"],
                                           root, {}, root, "timeout", 0.1)
            self.assertEqual(command["outcome"], "TIMEOUT")
            self.assertFalse(workflow.successful(command))
            self.assertIsNotNone(command["exit_code"])

    def test_linux_execution_guard_never_imports_or_touches_native_runner(self):
        report = {}
        with mock.patch.object(workflow.platform, "system", return_value="Linux"), \
                mock.patch.object(workflow.importlib.util, "spec_from_file_location", side_effect=AssertionError):
            with workflow.execution_guard(Path("/unused"), report) as current:
                current()
        self.assertEqual(report["native_worker"]["status"], "NOT_APPLICABLE")

    def test_macos_guard_refuses_wrong_original_host_before_runner_import(self):
        with mock.patch.object(workflow.platform, "system", return_value="Darwin"), \
                mock.patch.object(workflow.importlib.util, "spec_from_file_location", side_effect=AssertionError):
            with self.assertRaises(workflow.Refusal):
                with workflow.execution_guard(Path("/wrong-source"), {}):
                    self.fail("guard cannot yield")

    def test_mocked_macos_guard_owns_original_lock_rechecks_and_releases_on_error(self):
        """Exercise ownership logic with inert doubles; never load a native module."""
        config = {"mode": "native", "source_repo": str(workflow.NATIVE_ROOT)}
        config_hash = workflow.digest(json.dumps(config, sort_keys=True, separators=(",", ":")).encode())
        held, events = [False], []

        class FakeState:
            def config(self):
                self_check()
                return config

            def jobs(self):
                self_check()
                return []

        def self_check():
            if not held[0]:
                raise AssertionError("context must be read while original lock is held")

        @contextmanager
        def worker_lock(_state):
            self.assertFalse(held[0])
            held[0] = True
            events.append("acquired")
            try:
                yield
            finally:
                events.append("released")
                held[0] = False

        class RunnerError(Exception):
            pass

        def load(module):
            module.State = lambda _: FakeState()
            module.worker_lock = worker_lock
            module.RunnerError = RunnerError

        spec = SimpleNamespace(name="inert_runner_for_unit_test", loader=SimpleNamespace(exec_module=load))
        report = {}
        with mock.patch.object(workflow.platform, "system", return_value="Darwin"), \
                mock.patch.object(workflow.platform, "machine", return_value="arm64"), \
                mock.patch.object(workflow.platform, "node", return_value="inert-host"), \
                mock.patch.object(workflow.os, "getuid", return_value=501), \
                mock.patch.object(workflow.os, "geteuid", return_value=501), \
                mock.patch.object(workflow, "NATIVE_CONFIG_SHA256", config_hash), \
                mock.patch.object(workflow, "NATIVE_HOST_SHA256", workflow.digest(b"inert-host")), \
                mock.patch.object(workflow, "file_record", return_value={"sha256": workflow.NATIVE_RUNNER_SHA256}), \
                mock.patch.object(workflow.importlib.util, "spec_from_file_location", return_value=spec), \
                mock.patch.object(workflow.importlib.util, "module_from_spec", return_value=SimpleNamespace()):
            with self.assertRaisesRegex(workflow.Refusal, "ORIGINAL_NATIVE_RUNNER_CONTEXT_CHANGED"):
                with workflow.execution_guard(workflow.NATIVE_ROOT, report) as current:
                    self.assertTrue(held[0])
                    current()
                    config["mode"] = "fixture"
                    current()
        self.assertFalse(held[0])
        self.assertEqual(events, ["acquired", "released"])
        self.assertEqual(report["native_worker"]["status"], "ACQUIRED_EXISTING_WORKER_LOCK")

    def test_mocked_macos_busy_original_worker_refuses_before_body(self):
        class RunnerError(Exception):
            pass

        @contextmanager
        def busy(_state):
            raise RunnerError("WORKER_BUSY")
            yield

        def load(module):
            module.State = lambda _: None
            module.worker_lock = busy
            module.RunnerError = RunnerError

        spec = SimpleNamespace(name="inert_busy_runner_for_unit_test", loader=SimpleNamespace(exec_module=load))
        with mock.patch.object(workflow.platform, "system", return_value="Darwin"), \
                mock.patch.object(workflow.platform, "machine", return_value="arm64"), \
                mock.patch.object(workflow.os, "getuid", return_value=501), \
                mock.patch.object(workflow.os, "geteuid", return_value=501), \
                mock.patch.object(workflow, "file_record", return_value={"sha256": workflow.NATIVE_RUNNER_SHA256}), \
                mock.patch.object(workflow.importlib.util, "spec_from_file_location", return_value=spec), \
                mock.patch.object(workflow.importlib.util, "module_from_spec", return_value=SimpleNamespace()):
            with self.assertRaisesRegex(workflow.Refusal, "NATIVE_RUNNER_BUSY_OR_UNAVAILABLE"):
                with workflow.execution_guard(workflow.NATIVE_ROOT, {}):
                    self.fail("busy original worker cannot yield")


if __name__ == "__main__":
    unittest.main()
