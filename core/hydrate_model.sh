#!/bin/sh
# core/hydrate_model.sh — Model Weight Hydration Entrypoint (FS-706 / D-R3 / D-R8)
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
unset ENV BASH_ENV CDPATH

TARGET="${1:-llada-8b-instruct}"
PROFILE="${2:-L1}"
MODE="${3:-async}"
EXTRA_FLAG=""
EXTRA_VAL=""

if [ "$#" -ge 4 ]; then
  case "$4" in
    --dmg)
      EXTRA_FLAG="--dmg"
      if [ "$#" -ge 5 ]; then
        EXTRA_VAL="$5"
      fi
      ;;
    *)
      EXTRA_VAL="$4"
      ;;
  esac
fi

CLI=/opt/enterprise/enclave/bin/mcp-enclave
[ -x "$CLI" ] || { echo 'verified installed CLI missing' >&2; exit 20; }

case "$MODE" in
  --sync|sync)
    echo "==> Synchronously hydrating $TARGET ($PROFILE)..."
    if [ -n "$EXTRA_FLAG" ] && [ -n "$EXTRA_VAL" ]; then
      exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy hydrate --profile "$PROFILE" --target "$TARGET" --sync "$EXTRA_FLAG" "$EXTRA_VAL"
    else
      exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy hydrate --profile "$PROFILE" --target "$TARGET" --sync
    fi
    ;;
  --async|async|"")
    echo "==> Submitting detached hydration job for $TARGET ($PROFILE)..."
    if [ -n "$EXTRA_FLAG" ] && [ -n "$EXTRA_VAL" ]; then
      exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy hydrate --profile "$PROFILE" --target "$TARGET" --async "$EXTRA_FLAG" "$EXTRA_VAL"
    else
      exec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$CLI" deploy hydrate --profile "$PROFILE" --target "$TARGET" --async
    fi
    ;;
  *)
    echo "Usage: $0 <target-slug> <L1|L2|L3> [--sync|--async] [--dmg <path>]" >&2
    exit 64
    ;;
esac
