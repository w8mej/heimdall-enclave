#!/usr/bin/env python3
"""Prepare or run bounded, source-bound YubiKey profile software acceptance.

Physical factors remain TEST LATER. This command never starts installed services,
opens a physical authenticator, submits a real PIN or launches a GUI. The sole
executable test target uses synthetic factors through production ceremony code.
Exit 0 means PREPARED or selected SOFTWARE PASS, never profile qualification;
1 means a test/accounting failure; 2 means unavailable prerequisites/BLOCKED.
"""
import argparse
import copy
from contextlib import contextmanager
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid

sys.dont_write_bytecode = True
PROFILES = ("L1", "L2", "L3")
ACTIONS = ("A1", "A2", "A3", "A4")
TARGET = "profile_action_acceptance"
PACKAGE = "enclave-custody-vaultd"
MAX_LOG = 16 * 1024 * 1024
SOURCE_DIRS = ("crates", "services", "vendor",
               "schemas", "policies", "proto", "wit")
SOURCE_FILES = (
    "Cargo.toml", "Cargo.lock", ".cargo/config.toml", "promptyubikey.md",
    "scripts/yubikey-profile-tests.py", "scripts/yubikey-profile-prerequisites.py",
    "scripts/tests/test_yubikey_profile_tests.py",
    "scripts/tests/test_yubikey_profile_prerequisites.py",
    "docs/YUBIKEY_PHYSICAL_DIAGNOSTICS.md",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-09.md",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-13.md",
    "FINISHME_LawrenceZipper/YUBIKEY_IMPLEMENTATION/YK-19.md",
    "docs/releases/yubikey-diagnostics-2026-11-16/CHECKPOINT.json",
    "docs/remediation/yubikey-decisions-20261115/YKD-01.md",
    "docs/remediation/yubikey-decisions-20261115/YKD-08.md",
    "docs/remediation/yubikey-decisions-20261115/YKD-09.md",
)
RELATED = (
    "software_l2_critical_actions_never_read_pin",
    "software_l3_critical_actions_acquire_fresh_pin_and_signed_uv",
    "software_l3_pin_provider_failure_never_arms_key",
    "software_l3_missing_or_tampered_signed_uv_refuses",
    "software_l3_egress_denial_refuses_after_verified_uv",
    "software_a4_inherits_oidc_for_every_profile",
    "software_org_root_inherits_quorum_for_hardware_profiles",
    "software_l2_a2_lease_is_caller_namespace_arguments_and_expiry_bound",
)
NATIVE_ROOT = Path(os.environ.get("ENCLAVE_NATIVE_ROOT", str(
    Path(__file__).resolve().parents[1]))).resolve()
# The pinned runner lives outside the repository; it no longer sits at NATIVE_ROOT.parents[1].
NATIVE_RUNNER_PATH = Path(os.environ.get(
    "ENCLAVE_NATIVE_RUNNER",
    str(Path.home() / "Repository/triton-toolkit-11e8146/tools/macos-runner/mac_runner.py"),
))
NATIVE_RUNNER_SHA256 = "87fb45fd63c1b48889a04c199240f23e8adc656c0dd88fffb9c6045dada903b5"
NATIVE_CONFIG_SHA256 = "b8d019ec80d4984bddbc2f76b56fe5ba4a699e9b4610042fc3f3302c590091e1"
NATIVE_HOST_SHA256 = "1849816ebf14163e1e08101030841e1e05b29a2689d4f81426cab5270bd07afb"
NATIVE_TOOL_SHA256 = {
    "cargo": "798a97c06e6fc3a63f1b7e3141f87e515e6bc8da1527bc32e19ba27d86bb89c5",
    "rustc": "af4a9eb303553510e9d74220636dc4b21f8574ddeab73741bf6b892adc49c21c",
}


class Refusal(Exception):
    """Stable failure code; no source/environment/secret contents in errors."""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def file_record(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW |
                 os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0 <= info.st_size <= 512 * 1024 * 1024:
            raise Refusal("NONREGULAR_INPUT")
        value = hashlib.sha256()
        count = 0
        while count <= info.st_size:
            part = os.read(fd, min(1024 * 1024, info.st_size + 1 - count))
            if not part:
                break
            count += len(part)
            value.update(part)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        if count != info.st_size or any(getattr(info, key) != getattr(after, key) for key in fields):
            raise Refusal("INPUT_CHANGED_DURING_OBSERVATION")
        return {"bytes": info.st_size, "sha256": value.hexdigest()}
    finally:
        os.close(fd)


def local_parts(repo, value):
    path = Path(value)
    if path.is_absolute():
        try:
            path = path.relative_to(repo)
        except ValueError:
            raise Refusal("OUTPUT_OUTSIDE_REPOSITORY") from None
    if not path.parts or any(p in ("", ".", "..") for p in path.parts):
        raise Refusal("INVALID_LOCAL_PATH")
    if any(ord(c) < 32 for c in str(path)):
        raise Refusal("INVALID_LOCAL_PATH")
    return path.parts


def local_dir(repo, value, exclusive=False):
    """Walk by directory FDs: no component may follow a symlink."""
    parts = local_parts(repo, value)
    parent = os.open(repo, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for index, part in enumerate(parts):
            try:
                os.mkdir(part, mode=0o700, dir_fd=parent)
            except FileExistsError:
                if exclusive and index == len(parts) - 1:
                    raise Refusal("OUTPUT_ALREADY_EXISTS") from None
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=parent)
            os.close(parent)
            parent = child
    finally:
        os.close(parent)
    return repo.joinpath(*parts)


def write_new(path, raw):
    if isinstance(raw, str):
        raw = raw.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT |
                 os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)


def write_json(path, value):
    write_new(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def expected_factors(profile, action):
    factors = {"SEP_WORKLOAD_KEY"}
    if action != "A1":
        factors.add("TOUCH_ID_COREAUTHUI")
    if profile == "L3":
        factors.add("YUBIKEY_PRESENT")
    if action in ("A3", "A4") and profile in ("L2", "L3"):
        factors.add("YUBIKEY_UP")
    if action in ("A3", "A4") and profile == "L3":
        factors.update(("YUBIKEY_PIN_UV", "ZK_EGRESS_GATE"))
    if action == "A4":
        factors.add("OIDC_STEP_UP")
    return sorted(factors)


def selected_tests(profiles, actions):
    names = [
        f"software_{p.lower()}_{a.lower()}" for p in profiles for a in actions]
    critical = any(a in actions for a in ("A3", "A4"))
    if "L2" in profiles and critical:
        names.append(RELATED[0])
    if "L3" in profiles and critical:
        names.extend(RELATED[1:5])
    if "A4" in actions:
        names.append(RELATED[5])
        if any(p in profiles for p in ("L2", "L3")):
            names.append(RELATED[6])
    if "L2" in profiles and "A2" in actions:
        names.append(RELATED[7])
    if not names or len(names) != len(set(names)):
        raise Refusal("EMPTY_OR_DUPLICATE_SELECTION")
    return names


def validate_prerequisites(report, profiles, actions):
    if (not isinstance(report, dict) or type(report.get("schema")) is not int
            or report["schema"] != 1 or report.get("mode") != "prepare"
            or report.get("status") not in ("PREPARED", "BLOCKED")
            or report.get("profiles") != list(profiles)
            or report.get("actions") != list(actions)):
        raise Refusal("PREREQUISITE_SCHEMA")
    cells = report.get("cells")
    expected = {(p, a) for p in profiles for a in actions}
    if not isinstance(cells, list) or len(cells) != len(expected):
        raise Refusal("MISSING_OR_DUPLICATE_CELLS")
    seen = set()
    for cell in cells:
        if not isinstance(cell, dict):
            raise Refusal("PREREQUISITE_SCHEMA")
        pair = (cell.get("profile"), cell.get("action"))
        if pair not in expected or pair in seen:
            raise Refusal("MISSING_OR_DUPLICATE_CELLS")
        seen.add(pair)
        p, a = pair
        factors = expected_factors(p, a)
        org = ["KOFN_ED25519_QUORUM"] if p != "L1" and a == "A4" else []
        pin = "SECURE_EXISTING_PIN_WHEN_REQUIRED" if p == "L3" else "NO_TYPED_FIDO2_PIN"
        needs_key = any(f.startswith("YUBIKEY_") for f in factors)
        if (cell.get("required_factors") != factors
                or cell.get("org_root_additional_factors") != org
                or cell.get("pin_policy") != pin
                or type(cell.get("external_key_required")) is not bool
                or cell["external_key_required"] != needs_key):
            raise Refusal("REQUIRED_FACTOR_OR_PIN_POLICY_MISMATCH")
        if cell.get("external_key", {}).get("status") != ("BLOCKED" if needs_key else "NOT_REQUIRED"):
            raise Refusal("EXTERNAL_KEY_PREREQUISITE_MISMATCH")
        for field in ("physical", "authority", "startup"):
            if cell.get(field, {}).get("status") != "BLOCKED":
                raise Refusal("UNSUPPORTED_QUALIFICATION_CLAIM")
    return copy.deepcopy(cells)


def load_prerequisites(repo, profiles, actions):
    path = repo / "scripts/yubikey-profile-prerequisites.py"
    spec = importlib.util.spec_from_file_location(
        "yubikey_profile_prerequisites", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    result = module.build_report(repo, profiles, actions)
    validate_prerequisites(result, profiles, actions)
    return result


def source_snapshot(repo):
    names = set(SOURCE_FILES)
    for name in ("rust-toolchain", "rust-toolchain.toml", "build.rs"):
        if (repo / name).exists():
            names.add(name)
    for directory in SOURCE_DIRS:
        base = repo / directory
        if not base.exists():
            continue
        for parent, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in (
                "target", ".git", "__pycache__"))
            for dirname in dirs:
                if (Path(parent) / dirname).is_symlink():
                    raise Refusal("SYMLINK_SOURCE_DIRECTORY")
            for name in files:
                names.add((Path(parent) / name).relative_to(repo).as_posix())
    return {name: file_record(repo / name) for name in sorted(names)}


def parse_listing(raw):
    names = []
    summary = []
    for line in raw.splitlines():
        if line.endswith(": test"):
            name = line[:-6]
            if not re.fullmatch(r"[A-Za-z0-9_:]+", name):
                raise Refusal("INVALID_TEST_INVENTORY")
            names.append(name)
        elif re.fullmatch(r"\d+ tests?, \d+ benchmarks?", line):
            summary.append(line)
        elif line.strip():
            raise Refusal("UNEXPECTED_TEST_INVENTORY_OUTPUT")
    if (not names or len(names) != len(set(names)) or len(summary) != 1
            or summary[0] != f"{len(names)} {'test' if len(names) == 1 else 'tests'}, 0 benchmarks"):
        raise Refusal("EMPTY_DUPLICATE_OR_INCONSISTENT_INVENTORY")
    return names


def account_test(raw, selector, exit_code, total_tests=20):
    """An exit 0 alone, ignored tests and zero-test matches are never PASS."""
    executed = re.findall(
        r"^test ([A-Za-z0-9_:]+) \.\.\. (\S+).*$", raw, re.MULTILINE)
    summaries = re.findall(
        r"^test result: (\w+)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
        r"(\d+) measured; (\d+) filtered out; finished in [^\n]+$", raw, re.MULTILINE)
    return (exit_code == 0 and executed == [(selector, "ok")]
            and len(summaries) == 1 and summaries[0][:5] == ("ok", "1", "0", "0", "0")
            and summaries[0][5] == str(total_tests - 1)
            and len(re.findall(r"^running 1 test$", raw, re.MULTILINE)) == 1)


def configuration_snapshot(repo, cargo_home):
    paths = {cargo_home / "config", cargo_home / "config.toml"}
    for parent in (repo, *repo.parents):
        paths.update((parent / ".cargo/config", parent / ".cargo/config.toml"))
    records = {}
    for path in sorted(paths):
        if path.is_symlink():
            raise Refusal("SYMLINK_CARGO_CONFIG")
        if not path.exists():
            records[str(path)] = None
            continue
        record = file_record(path)
        # Only the repository's inert advisory setting is allowed. No runner,
        # wrapper, alias, alternate target, linker or network configuration.
        if path != repo / ".cargo/config.toml" or record["bytes"] > 4096:
            raise Refusal("UNSUPPORTED_CARGO_CONFIG")
        lines = [line.strip() for line in path.read_text().splitlines()
                 if line.strip() and not line.lstrip().startswith("#")]
        if lines != ["[future-incompat-report]", 'frequency = "never"']:
            raise Refusal("UNSUPPORTED_CARGO_CONFIG")
        records[str(path)] = record
    return records


def software_environment(repo, output, cargo_home, target_dir, cargo, rustc):
    tmp = local_dir(repo, f"target/ypt-{uuid.uuid4().hex[:8]}", exclusive=True)
    env = {key: os.environ[key] for key in ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL")
           if key in os.environ}
    env.update(PATH=os.pathsep.join(dict.fromkeys((str(cargo.parent), str(rustc.parent),
                                                  "/opt/homebrew/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin"))),
               CARGO_HOME=str(cargo_home), CARGO_TARGET_DIR=str(target_dir),
               CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0",
               CARGO_NET_OFFLINE="true", CARGO_TERM_COLOR="never", RUSTC=str(rustc),
               TMPDIR=str(tmp), TMP=str(tmp), TEMP=str(tmp), RUST_BACKTRACE="0")
    if platform.system() == "Darwin":
        env["DEVELOPER_DIR"] = "/Applications/Xcode.app/Contents/Developer"
    return env


def run_command(argv, repo, env, output, label, timeout):
    """No shell; bound the direct child, signal its group, retain observed logs."""
    stdout, stderr = output / f"{label}.stdout", output / f"{label}.stderr"
    started = time.monotonic()
    outcome, code = "NOT_STARTED", None
    process = None
    with open(stdout, "xb") as out, open(stderr, "xb") as err:
        try:
            process = subprocess.Popen(argv, cwd=repo, env=env, stdin=subprocess.DEVNULL,
                                       stdout=out, stderr=err, start_new_session=True)
            outcome = "EXITED"
            while process.poll() is None:
                if time.monotonic() - started >= timeout:
                    outcome = "TIMEOUT"
                    break
                if max(os.fstat(out.fileno()).st_size, os.fstat(err.fileno()).st_size) > MAX_LOG:
                    outcome = "LOG_LIMIT"
                    break
                time.sleep(0.05)
        except OSError:
            outcome = "SPAWN_FAILED"
        finally:
            if process is not None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2)
                code = process.returncode
    if max(stdout.stat().st_size, stderr.stat().st_size) > MAX_LOG:
        outcome = "LOG_LIMIT"
    return {"argv": [str(x) for x in argv], "outcome": outcome, "exit_code": code,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "process_tree_completion": "UNKNOWN",
            "log_scope": "OBSERVED_PREFIX_NOT_FINAL_CLOSED",
            "stdout": {"path": stdout.name, **file_record(stdout)},
            "stderr": {"path": stderr.name, **file_record(stderr)}}


def successful(command):
    return command["outcome"] == "EXITED" and command["exit_code"] == 0


def read_log(output, command, name="stdout"):
    path = output / command[name]["path"]
    if path.stat().st_size > MAX_LOG:
        raise Refusal("LOG_LIMIT")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        raw = stream.read(MAX_LOG + 1)
    if len(raw) != command[name]["bytes"] or digest(raw) != command[name]["sha256"]:
        raise Refusal("OBSERVED_LOG_CHANGED")
    return raw.decode("utf-8", errors="strict")


def cargo_messages(raw):
    messages = []
    for line in raw.splitlines():
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            raise Refusal("INVALID_CARGO_JSON") from None
        if not isinstance(message, dict):
            raise Refusal("INVALID_CARGO_JSON")
        messages.append(message)
    finished = [m for m in messages if m.get("reason") == "build-finished"]
    if len(finished) != 1 or finished[0].get("success") is not True:
        raise Refusal("CARGO_SUCCESS_NOT_ACCOUNTED")
    return messages


def account_production_check(raw, repo):
    artifacts = [m for m in cargo_messages(raw)
                 if m.get("reason") == "compiler-artifact"
                 and m.get("target", {}).get("name") == "enclave_custody_vaultd"
                 and m.get("target", {}).get("kind") == ["lib"]]
    if (len(artifacts) != 1 or artifacts[0].get("features") != []
            or artifacts[0].get("profile", {}).get("test") is not False
            or artifacts[0].get("target", {}).get("src_path") != str(repo / f"crates/{PACKAGE}/src/lib.rs")):
        raise Refusal("NORMAL_PRODUCTION_CHECK_NOT_ACCOUNTED")
    return {"status": "PASS", "features": [], "simulation": False,
            "target": "enclave_custody_vaultd", "scope": "normal production library checking only"}


def built_binary(raw, target_dir, repo=None):
    matches = []
    for message in cargo_messages(raw):
        if (message.get("reason") == "compiler-artifact"
                and message.get("target", {}).get("name") == TARGET
                and message.get("target", {}).get("kind") == ["test"]
                and message.get("profile", {}).get("test") is True
                and message.get("executable")):
            matches.append(message)
    if len(matches) != 1:
        raise Refusal("MISSING_OR_DUPLICATE_TEST_ARTIFACT")
    message = matches[0]
    if repo is not None and message["target"].get("src_path") != str(repo / f"crates/{PACKAGE}/tests/{TARGET}.rs"):
        raise Refusal("TEST_ARTIFACT_SOURCE_MISMATCH")
    if not {"simulation", "ctap-emulator"}.issubset(message.get("features", [])):
        raise Refusal("SOFTWARE_FEATURES_NOT_RECORDED")
    if "macos-hid" in message.get("features", []):
        raise Refusal("PHYSICAL_TRANSPORT_FEATURE_REFUSED")
    path = Path(message["executable"])
    try:
        path.relative_to(target_dir)
    except ValueError:
        raise Refusal("TEST_ARTIFACT_OUTSIDE_TARGET") from None
    if path.resolve() != path or not os.access(path, os.X_OK):
        raise Refusal("UNSAFE_TEST_ARTIFACT")
    return path, sorted(message["features"])


def tool_path(repo, value, name):
    tool_dir = "phase1-darwin-msrv-tools" if platform.system() == "Darwin" else "phase1-msrv-tools"
    found = value or repo / "target" / tool_dir / "rust/bin" / name
    if not found:
        raise Refusal(f"{name.upper()}_UNAVAILABLE")
    path = Path(found).resolve(strict=True)
    try:
        path.relative_to(repo)
    except ValueError:
        raise Refusal("TOOL_OUTSIDE_REPOSITORY") from None
    file_record(path)
    if not os.access(path, os.X_OK):
        raise Refusal("TOOL_NOT_EXECUTABLE")
    return path


@contextmanager
def execution_guard(repo, report):
    """The existing Mac worker lock is real queue ownership, never a CLI claim."""
    if platform.system() != "Darwin":
        report["native_worker"] = {
            "status": "NOT_APPLICABLE", "reason": "portable Linux software only"}
        yield lambda: None
        return
    if (repo != NATIVE_ROOT or platform.machine() != "arm64" or os.getuid() != 501
            or os.geteuid() != 501 or sys.flags.optimize != 0):
        raise Refusal("ORIGINAL_NATIVE_HOST_USER_REQUIRED")
    runner_path = NATIVE_RUNNER_PATH
    if file_record(runner_path)["sha256"] != NATIVE_RUNNER_SHA256:
        raise Refusal("NATIVE_RUNNER_SOURCE_CHANGED")
    spec = importlib.util.spec_from_file_location(
        "yubikey_original_native_runner", runner_path)
    runner = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = runner
    spec.loader.exec_module(runner)
    state = runner.State(os.environ.get("ENCLAVE_RUNNER_STATE", str(
        Path.home() / "Library/Application Support/depotRunner")))

    def current():
        config = state.config()
        config_hash = digest(json.dumps(
            config, sort_keys=True, separators=(",", ":")).encode())
        if (config_hash != NATIVE_CONFIG_SHA256 or config.get("mode") != "native"
                or Path(config.get("source_repo", "")).resolve() != NATIVE_ROOT
                or digest(platform.node().encode()) != NATIVE_HOST_SHA256
                or file_record(runner_path)["sha256"] != NATIVE_RUNNER_SHA256):
            raise Refusal("ORIGINAL_NATIVE_RUNNER_CONTEXT_CHANGED")
        if any(job["status"] in {"RUNNING", "QUEUED", "WAITING_FOR_HUMAN"} for job in state.jobs()):
            raise Refusal("NATIVE_RUNNER_BUSY")

    try:
        with runner.worker_lock(state):
            current()
            report["native_worker"] = {"status": "ACQUIRED_EXISTING_WORKER_LOCK", "uid": os.geteuid(),
                                       "runner_sha256": NATIVE_RUNNER_SHA256,
                                       "config_sha256": NATIVE_CONFIG_SHA256,
                                       "hostname_sha256": NATIVE_HOST_SHA256, "worker_busy": False}
            try:
                yield current
            finally:
                current()
    except runner.RunnerError:
        raise Refusal("NATIVE_RUNNER_BUSY_OR_UNAVAILABLE") from None


def run_software(repo, output, args, report, current):
    cargo, rustc = tool_path(repo, args.cargo, "cargo"), tool_path(
        repo, args.rustc, "rustc")
    cargo_home = local_dir(repo, args.cargo_home)
    target_dir = local_dir(repo, args.target_dir)
    # One software build queue per target directory; never remove a live lock.
    lock = os.open(target_dir / ".yubikey-profile-tests.lock",
                   os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refusal("SOFTWARE_BUILD_QUEUE_BUSY") from None
        before_config = configuration_snapshot(repo, cargo_home)
        report["cargo_configs_before"] = before_config
        env = software_environment(
            repo, output, cargo_home, target_dir, cargo, rustc)
        report["environment"] = {key: env[key]
                                 for key in env if key not in ("HOME", "USER", "LOGNAME")}
        tools = {name: {"path": str(path), **file_record(path)}
                 for name, path in (("cargo", cargo), ("rustc", rustc))}
        report["tools_before"] = tools
        if platform.system() == "Darwin" and any(tools[name]["sha256"] != expected
                                                 for name, expected in NATIVE_TOOL_SHA256.items()):
            raise Refusal("NATIVE_TOOL_IDENTITY_CHANGED")
        report["free_bytes_before"] = shutil.disk_usage(repo).free
        floor = 5_905_580_032 if platform.system() == "Darwin" else 4_000_000_000
        if report["free_bytes_before"] < floor:
            raise Refusal("SOFTWARE_BUILD_SPACE_UNAVAILABLE")
        deadline = time.monotonic() + args.timeout

        def checked(argv, label, limit):
            current()
            if (source_snapshot(repo) != report["sources_before"]
                    or configuration_snapshot(repo, cargo_home) != before_config
                    or any(file_record(Path(value["path"])) != {k: value[k] for k in ("bytes", "sha256")}
                           for value in tools.values())):
                raise Refusal("SOURCE_CONFIG_OR_TOOL_DRIFT")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Refusal("WORKFLOW_DEADLINE")
            command = run_command(argv, repo, env, output,
                                  label, min(limit, remaining))
            report["commands"].append(command)
            return command

        for name, path in (("cargo", cargo), ("rustc", rustc)):
            command = checked([str(path), "--version"], name + "-version", 10)
            if not successful(command):
                raise Refusal("TOOL_VERSION_UNAVAILABLE")
            tools[name]["version"] = read_log(output, command).strip()
        command = checked([str(cargo), "check", "--locked", "--offline", "--manifest-path", str(repo / "Cargo.toml"),
                           "-p", PACKAGE, "--lib", "--no-default-features", "--message-format=json"],
                          "production-check", args.timeout)
        if not successful(command):
            raise Refusal("NORMAL_PRODUCTION_CHECK_FAILED_OR_UNAVAILABLE")
        report["production_check"] = account_production_check(
            read_log(output, command), repo)
        report["production_check"]["command_index"] = len(
            report["commands"]) - 1
        argv = [str(cargo), "test", "--locked", "--offline", "--manifest-path", str(repo / "Cargo.toml"),
                "-p", PACKAGE, "--no-default-features", "--features", "simulation",
                "--test", TARGET, "--no-run", "--message-format=json"]
        command = checked(argv, "compile", args.timeout)
        if not successful(command):
            raise Refusal("SOFTWARE_BUILD_FAILED_OR_UNAVAILABLE")
        binary, features = built_binary(
            read_log(output, command), target_dir, repo)
        binary_before = file_record(binary)
        report["test_binary"] = {"path": str(
            binary), **binary_before, "features": features}
        command = checked([str(binary), "--list"], "list", 15)
        if not successful(command):
            raise Refusal("TEST_LIST_FAILED")
        inventory = parse_listing(read_log(output, command))
        report["test_inventory"] = inventory
        required = selected_tests(PROFILES, ACTIONS)
        if set(inventory) != set(required):
            raise Refusal("MISSING_OR_UNREVIEWED_TEST_INVENTORY")
        for index, selector in enumerate(report["selected_tests"]):
            if file_record(binary) != binary_before:
                raise Refusal("TEST_BINARY_DRIFT")
            command = checked([str(binary), "--exact", selector, "--test-threads=1", "--color=never"],
                              f"test-{index + 1:02}", 30)
            passed = successful(command) and account_test(
                read_log(output, command), selector, command["exit_code"], len(inventory))
            report["test_results"].append({"selector": selector, "status": "PASS" if passed else "FAIL",
                                           "command_index": len(report["commands"]) - 1})
        if file_record(binary) != binary_before:
            raise Refusal("TEST_BINARY_DRIFT")
        report["cargo_configs_after"] = configuration_snapshot(
            repo, cargo_home)
        if report["cargo_configs_after"] != before_config:
            raise Refusal("CARGO_CONFIG_DRIFT")
        report["tools_after"] = {name: {"path": str(path), **file_record(path)}
                                 for name, path in (("cargo", cargo), ("rustc", rustc))}
        if any({k: report["tools_after"][name][k] for k in ("path", "bytes", "sha256")}
               != {k: value[k] for k in ("path", "bytes", "sha256")} for name, value in tools.items()):
            raise Refusal("TOOL_DRIFT")
    finally:
        os.close(lock)


def finalize(report):
    actual = report["test_results"]
    wanted = report["selected_tests"]
    cells_valid = ({(c["profile"], c["action"]) for c in report["cells"]}
                   == {(p, a) for p in report["profiles"] for a in report["actions"]}
                   and len(report["cells"]) == len(report["profiles"]) * len(report["actions"]))
    complete = (cells_valid and [row["selector"] for row in actual] == wanted
                and all(row["status"] == "PASS" for row in actual) and bool(actual)
                and report.get("production_check", {}).get("status") == "PASS"
                and report["production_check"].get("features") == []
                and report["production_check"].get("simulation") is False
                and not report["errors"])
    by_name = {row["selector"]: row["status"] for row in actual}
    for cell in report["cells"]:
        name = f"software_{cell['profile'].lower()}_{cell['action'].lower()}"
        # Related failures invalidate the run's software claim as well.
        status = "PASS" if complete else (
            "FAIL" if name in by_name else "NOT_RUN")
        cell["software"] = {"status": status, "selector": name, "actual_cell_test": by_name.get(name, "NOT_RUN"),
                            "scope": "synthetic factors through production ceremony/client/verifier"}
    report["qualification"] = "NOT_ESTABLISHED"
    report["physical_preference"] = "TEST_LATER"
    if report["mode"] == "prepare" and not report["errors"]:
        report["status"] = "PREPARED"
        return 0
    report["status"] = "PASS" if complete else (
        "FAIL" if actual else "BLOCKED")
    return 0 if complete else (1 if actual else 2)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--mode", choices=("prepare",
                        "software"), default="prepare")
    parser.add_argument("--profile", choices=(*PROFILES, "all"), default="all")
    parser.add_argument("--action", choices=(*ACTIONS, "all"), default="all")
    parser.add_argument(
        "--output", help="new repository-local directory (default: unique target/yp-...)")
    parser.add_argument(
        "--cargo", help="explicit Cargo executable; no inherited Cargo/Rust flags")
    parser.add_argument("--rustc", help="explicit matching rustc executable")
    darwin = platform.system() == "Darwin"
    parser.add_argument("--cargo-home", default="target/phase1-darwin-cargo" if darwin else "target/phase1-cargo",
                        help="repository-local warmed offline cache")
    parser.add_argument("--target-dir", default="target/phase1-darwin-msrv-build" if darwin else "target/release-engineering-linux-20261114",
                        help="repository-local warmed software build cache")
    parser.add_argument("--timeout", type=int, default=600,
                        help="whole software command budget, 1..1800 seconds")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 1800:
        parser.error("--timeout must be 1..1800")
    repo = Path(__file__).resolve().parents[1]
    profiles = PROFILES if args.profile == "all" else (args.profile,)
    actions = ACTIONS if args.action == "all" else (args.action,)
    os.umask(0o077)
    try:
        output = local_dir(
            repo, args.output or f"target/yp-{uuid.uuid4().hex[:12]}", exclusive=True)
    except (OSError, Refusal):
        print("BLOCKED: output must be a new repository-local directory without symlinks", file=sys.stderr)
        return 2
    report = {"schema": 1, "mode": args.mode, "profiles": list(profiles), "actions": list(actions),
              "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "platform": {"system": platform.system(), "machine": platform.machine()},
              "selected_tests": selected_tests(profiles, actions), "test_results": [], "commands": [],
              "cells": [], "errors": [], "side_effects": "software compilation and isolated synthetic fixtures only",
              "exclusions": ["physical Touch ID/SEP and authenticator factors", "installed distinct-UID startup/readiness/PF/Begin",
                             "actual independent IdP/organization quorum authority", "independent ZK/compliance/backend qualification",
                             "lifecycle/erasure measurements and complete profile qualification"]}
    try:
        report["sources_before"] = source_snapshot(repo)
        prerequisite = load_prerequisites(repo, profiles, actions)
        report["cells"] = validate_prerequisites(
            prerequisite, profiles, actions)
        write_json(output / "prerequisites.json", prerequisite)
        report["prerequisites"] = {
            "path": "prerequisites.json", **file_record(output / "prerequisites.json")}
        if prerequisite["status"] != "PREPARED":
            raise Refusal("STATIC_PREREQUISITES_BLOCKED")
        if not (repo / f"crates/{PACKAGE}/tests/{TARGET}.rs").is_file():
            raise Refusal("SOFTWARE_TARGET_SOURCE_MISSING")
        if args.mode == "software":
            with execution_guard(repo, report) as current:
                run_software(repo, output, args, report, current)
    except Refusal as error:
        report["errors"].append(str(error))
    except (OSError, ValueError, UnicodeError, ImportError, AttributeError, TypeError, KeyError,
            RecursionError, subprocess.SubprocessError):
        report["errors"].append("WORKFLOW_INPUT_OR_IO_UNAVAILABLE")
    finally:
        try:
            report["sources_after"] = source_snapshot(repo)
            if report.get("sources_before") != report["sources_after"]:
                report["errors"].append("SOURCE_DRIFT")
        except (OSError, Refusal):
            report["errors"].append("SOURCE_RECHECK_UNAVAILABLE")
    code = finalize(report)
    report["exit_code"] = code
    write_json(output / "report.json", report)
    print(f"{report['status']}: {output.relative_to(repo)}/report.json")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
