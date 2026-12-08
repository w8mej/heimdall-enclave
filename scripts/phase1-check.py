#!/usr/bin/env python3
"""Record a bounded repository check. Optional Linux chroot keeps fixtures here.

No mounts, account changes, downloads, system installs or parent Git operations.
The isolated mode copies the test executable, its loader/libraries, sh and sleep
under target, then changes only the child process's root. It supplies no real
/proc: holder observation tests MUST run outside this fixture-only environment.
--null-device-fixture supplies a real /dev/null as child stdin for the broker's
special-file refusal test; no device node, mount or path substitution is created.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", "-C", str(REPO), *args], text=True).strip()


def source_digest():
    paths = subprocess.check_output(
        ["git", "-C", str(REPO), "ls-files", "-co", "--exclude-standard", "-z"]).split(b"\0")
    digest = hashlib.sha256()
    for raw in sorted(set(paths)):
        if not raw or raw.startswith((b"docs/remediation/phase1-20261113/evidence/", b"target/")):
            continue
        path = REPO / os.fsdecode(raw)
        if path.is_file():
            digest.update(
                raw + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def isolated(binary, fixture_executables=()):
    if os.uname().sysname != "Linux" or os.geteuid() != 0:
        raise RuntimeError(
            "isolated fixture execution requires Linux root; native acceptance is separate")
    jail = Path(tempfile.mkdtemp(
        prefix="phase1-fixture-", dir=REPO / "target"))
    os.chmod(jail, 0o700)
    copied = {}

    def copy(path, destination=None):
        source = Path(path).resolve(strict=True)
        destination = jail / (str(destination or path).lstrip("/"))
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        shutil.copy2(source, destination)
        copied[str(destination.relative_to(jail))] = hashlib.sha256(
            source.read_bytes()).hexdigest()
        result = subprocess.run(["ldd", str(source)],
                                capture_output=True, text=True)
        for lib in re.findall(r"(?:=>\s*)?(/[^\s()]+)", result.stdout):
            target = jail / lib.lstrip("/")
            if not target.exists():
                copy(lib)

    copy(binary, "/bin/phase1-test")
    # Integration tests may launch a repository-built companion through the
    # absolute CARGO_BIN_EXE path baked into their executable. Supply that
    # exact path only inside the child root, together with its loader/libraries.
    for executable in fixture_executables:
        copy(executable)
    for name in ("sh", "sleep"):
        copy(shutil.which(name), "/bin/" + name)
    (jail / "tmp").mkdir(mode=0o1777)
    os.chmod(jail / "tmp", 0o1777)
    (jail / "target").mkdir(mode=0o700)
    (jail / "dev").mkdir()
    # Device creation is unavailable in some containers. Do not substitute a
    # regular file: record those fixtures as skipped/blocked at invocation.
    try:
        os.mknod(jail / "dev/null", stat.S_IFCHR | 0o666, os.makedev(1, 3))
    except PermissionError:
        copied["dev/null"] = "UNAVAILABLE: no device pathname; optional inherited fixture is separate"
    (jail / "proc/self").mkdir(parents=True)
    (jail / "proc/self/exe").symlink_to("/bin/phase1-test")

    def child_root():
        os.chroot(jail)
        os.chdir("/")
        os.umask(0o077)

    return jail, copied, child_root


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--label", required=True)
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--isolate", action="store_true")
    parser.add_argument("--null-device-fixture", action="store_true")
    parser.add_argument("--fixture-executable", action="append", default=[],
                        help="Repository executable to copy at its baked absolute path inside --isolate")
    parser.add_argument(
        "--output", default="docs/remediation/phase1-20261113/evidence/final")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or not re.fullmatch(r"[a-zA-Z0-9_-]+", args.label):
        parser.error("supply a safe label and a command after --")
    if args.null_device_fixture and not args.isolate:
        parser.error(
            "--null-device-fixture is only for isolated test fixtures")
    companions = []
    if args.fixture_executable and not args.isolate:
        parser.error("--fixture-executable requires --isolate")
    for name in args.fixture_executable:
        path = (REPO / name).resolve(strict=True)
        path.relative_to(REPO)
        if not path.is_file() or not os.access(path, os.X_OK):
            parser.error(
                "fixture executable must be an executable repository file")
        companions.append(path)
    output = (REPO / args.output).resolve()
    output.relative_to(REPO)
    output.mkdir(parents=True, exist_ok=True)
    record = {"command": command, "head": git("rev-parse", "HEAD"), "branch": git("branch", "--show-current"),
              "source_sha256_before": source_digest(), "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "isolated_fixture": args.isolate, "native_acceptance": False}
    executable = (REPO / command[0]).resolve()
    if executable.is_file() and executable.is_relative_to(REPO):
        record["executable_sha256"] = hashlib.sha256(
            executable.read_bytes()).hexdigest()
    jail = None
    null_input = None
    start = time.monotonic()
    try:
        def preexec(): return os.umask(0o077)
        actual = command
        env = os.environ.copy()
        if args.null_device_fixture:
            null_input = open(os.devnull, "rb", buffering=0)
            device = os.fstat(null_input.fileno())
            if not stat.S_ISCHR(device.st_mode):
                raise RuntimeError(
                    "the inherited null fixture must be a real character device")
            record["inherited_null_fixture"] = {"via": "child stdin", "mode": device.st_mode,
                                                "dev": device.st_dev, "ino": device.st_ino, "rdev": device.st_rdev}
            env["depot_PHASE1_NULL_STDIN"] = "1"
        if args.isolate:
            binary = (REPO / command[0]).resolve()
            binary.relative_to(REPO)
            jail, copied, preexec = isolated(binary, companions)
            record["copied_runtime_sha256"] = copied
            actual = ["/bin/phase1-test", *command[1:]]
            env.update(TMPDIR="/tmp", PATH="/bin", HOME="/tmp")
        with (output / (args.label + ".stdout")).open("wb") as stdout, (output / (args.label + ".stderr")).open("wb") as stderr:
            try:
                process = subprocess.Popen(actual, cwd=REPO, env=env, preexec_fn=preexec,
                                           stdin=null_input,
                                           stdout=stdout, stderr=stderr, start_new_session=True)
                try:
                    record["exit_code"] = process.wait(timeout=args.timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
                    raise
            except subprocess.TimeoutExpired:
                record.update(exit_code=124, error="CHECK_DEADLINE")
    except Exception as error:
        record.update(exit_code=125, error=str(error))
    finally:
        if null_input is not None:
            null_input.close()
        if jail:
            shutil.rmtree(jail)
        record.update(elapsed_seconds=round(time.monotonic() - start, 3), source_sha256_after=source_digest(),
                      finished_utc=dt.datetime.now(dt.timezone.utc).isoformat())
        record["source_stable"] = record["source_sha256_before"] == record["source_sha256_after"]
        (output / (args.label + ".json")
         ).write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(record))
    return record["exit_code"] if record["source_stable"] else 126


if __name__ == "__main__":
    raise SystemExit(main())
