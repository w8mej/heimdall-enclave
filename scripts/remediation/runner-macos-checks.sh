#!/usr/bin/env bash
# Portable/reference checks plus native Metal execution only when running on macOS.
set -uo pipefail
if [[ "$(uname -s)" != Darwin ]]; then
  echo 'NOT RUN: native runner validation requires macOS' >&2
  exit 77
fi
runner_root=$(git rev-parse --show-toplevel) || exit 1
cd "$runner_root" || exit 1
runner_evidence=${depot_RUNNER_EVIDENCE:-$(mktemp -d "${TMPDIR:-/tmp}/depot-runner-evidence.XXXXXX")}
mkdir -p "$runner_evidence" || exit 1
runner_evidence=$(cd "$runner_evidence" && pwd)
export CARGO_TARGET_DIR="$runner_evidence/target"
{
  git rev-parse HEAD
  git status --short
  sw_vers
  uname -m
  rustc --version
  cargo --version
  xcrun --show-sdk-version
  system_profiler SPDisplaysDataType
} > "$runner_evidence/environment.txt" 2>&1
printf 'check\tresult\texit\n' > "$runner_evidence/results.tsv"
runner_failed=0
record() {
  local runner_name=$1
  shift
  "$@" > "$runner_evidence/$runner_name.log" 2>&1
  local runner_exit=$?
  local runner_result=PASS
  if [[ $runner_exit -ne 0 ]]; then runner_result=FAIL; runner_failed=1; fi
  printf '%s\t%s\t%s\n' "$runner_name" "$runner_result" "$runner_exit" >> "$runner_evidence/results.tsv"
}
record native-build cargo build -p enclave-model-runnerd --release --locked -j 2
record metal-release cargo test -p enclave-model-runnerd --test gap17_metal_backends --release --locked -j 2 -- --nocapture
record runner-regression cargo test -p enclave-model-runnerd --locked -j 2 -- --nocapture
record issuer-interop cargo test -p enclave-custody-vaultd --lib f142 --locked -j 2 -- --nocapture
printf '%s\n' "$runner_evidence"
exit "$runner_failed"
