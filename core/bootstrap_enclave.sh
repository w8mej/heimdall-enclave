#!/bin/sh
# core/bootstrap_enclave.sh — Canonical MDM Bootstrap Entrypoint (FS-706 / D-R9)
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset ENV BASH_ENV CDPATH

PROFILE="${1:-L1}"
case "$PROFILE" in
  L1|L2|L3) ;;
  *)
    echo "Usage: $0 <L1|L2|L3>"
    exit 64
    ;;
esac

[ "$(/usr/bin/uname -s)" = "Darwin" ] || { echo "bootstrap: macOS required"; exit 10; }
[ "$(/usr/bin/id -u)" -eq 0 ] || { echo "bootstrap: must run as root"; exit 1; }

CLI=/opt/enterprise/enclave/bin/mcp-enclave
[ -x "$CLI" ] || { echo 'verified installed CLI missing' >&2; exit 20; }

echo "==> [1/3] Executing pre-flight checks ($PROFILE)..."
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy preflight --profile "$PROFILE"

echo "==> [2/3] Executing idempotent installation ($PROFILE)..."
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy install --profile "$PROFILE"

echo "==> [3/3] Verifying deployment exit criteria ($PROFILE)..."
/usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy verify --profile "$PROFILE"

echo "==> depot Enclave bootstrap complete ($PROFILE)."
exit 0
