#!/bin/bash
# Read-only environment/inventory capture; no install, network or key changes.
set -euo pipefail
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
if [ "$(/usr/bin/uname -s)" != Darwin ]; then echo 'NOT RUN: macOS evidence requires Darwin' >&2; exit 69; fi
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?Usage: macos-evidence.sh /absolute/private/evidence-directory}
case "$OUT" in /*) ;; *) echo 'use absolute output path' >&2; exit 2 ;; esac
umask 077
/bin/mkdir -p "$OUT"
cd "$ROOT"
{
  /usr/bin/git rev-parse HEAD
  /usr/bin/git status --short --branch
  /usr/bin/sw_vers
  /usr/bin/uname -a
  /usr/bin/xcodebuild -version
  /usr/bin/xcrun swift --version
  "${CARGO_BIN:-$HOME/.cargo/bin/cargo}" --version
  "${RUSTC_BIN:-$HOME/.cargo/bin/rustc}" --version
  "${LEAN_BIN:-$HOME/.elan/bin/lean}" --version
  /usr/sbin/sysctl -n hw.model hw.memsize
  /usr/sbin/ioreg -r -c AppleSEPManager
} > "$OUT/environment.txt" 2>&1
{
  /usr/bin/fdesetup status
  /usr/bin/csrutil status
  /usr/sbin/spctl --status
} > "$OUT/platform-gates.txt" 2>&1
{
  /bin/launchctl print system/com.enterprise.enclave.supervisor
  for name in adapter cas custody ifc zk browser hydrate; do
    /bin/launchctl print "system/com.enterprise.enclave.$name" || true
  done
} > "$OUT/launchd.txt" 2>&1
{
  /usr/bin/stat -f '%Su:%Sg %Lp %N' /var/run/enclave /var/run/enclave/*
  /usr/bin/stat -f '%Su:%Sg %Lp %N' '/Library/Application Support/EnterpriseEnclave/tuf/root.json'
  /sbin/pfctl -s info
  /sbin/pfctl -a com.enterprise.llm.isolation -sr
  /sbin/pfctl -a com.enterprise.cas.swarm -sr
} > "$OUT/runtime-and-pf.txt" 2>&1
printf 'Evidence captured at %s; inspect command failures and record actual PASS/FAIL/BLOCKED per case.\n' "$OUT"
