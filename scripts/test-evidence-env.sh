#!/bin/sh
# Run a command with the private evidence directories some test suites
# require, so their failures are real rather than missing harness input:
#
#   depot_QUARANTINE_FENCE_EVIDENCE_DIR  QUIC poison fence tests (swarm-syncd)
#                                         and enterprise quarantine (enclave-core)
#   depot_ADMISSION_BROKER_EVIDENCE_DIR  served-quota tests (swarm-syncd)
#
# Each must be repository/target/<prefix>-*, owned by the caller, mode 0700.
#
#   scripts/test-evidence-env.sh cargo test -p enclave-swarm-syncd --lib
#
# Still environmental after this: the mcp-enclave oidc_session tests (a
# root-owned directory chain) and process-revocation scans that need root.
set -eu
cd "$(dirname "$0")/.."
TARGET=$(pwd -P)/target
FENCE="$TARGET/qf-evidence-local"
QUOTA="$TARGET/sq-evidence-local"
for d in "$FENCE" "$QUOTA"; do
  mkdir -p "$d"
  chmod 700 "$d"
done
depot_QUARANTINE_FENCE_EVIDENCE_DIR=$FENCE depot_ADMISSION_BROKER_EVIDENCE_DIR=$QUOTA exec "$@"
