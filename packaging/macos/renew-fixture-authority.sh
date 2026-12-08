#!/bin/sh
# Keep an installed L2 fixture fleet's authority current (B8). Run after
# install, then at least daily.
#
# 1. Enterprise policy: lives at most 24 h (MAX_POLICY_TTL_S). Custody and CAS
#    re-read it on every authorization, so replacing the installed file is
#    enough.
# 2. TUF freshness: custody accepts MDS and envelope-policy targets only while
#    CAS's last metadata refresh is within the L2 window (72 h). CAS counts a
#    refresh only when versions advance (a replayed timestamp never renews
#    freshness), so the fixture publisher re-signs a copy of the repository
#    with higher versions and pushes it to UID 702.
#
# Run from the repository WITHOUT sudo: signing uses the builder-private keys
# in .enclave-local. Only installing the policy and pushing metadata use sudo.
set -eu
cd "$(dirname "$0")/../.."
CLI=.enclave-local/dist/bin/mcp-enclave
SUPPORT="/Library/Application Support/EnterpriseEnclave"
[ "$(id -u)" != 0 ] || { echo 'renew-fixture-authority.sh: run without sudo' >&2; exit 2; }
[ -x "$CLI" ] || { echo "renew-fixture-authority.sh: $CLI missing (build first)" >&2; exit 2; }
[ -f "$SUPPORT/FIXTURE-AUTHORITIES.txt" ] || { echo 'renew-fixture-authority.sh: this host has no fixture install' >&2; exit 2; }
STAGE=$(mktemp -d .enclave-local/authority-renew.XXXXXXXX)
"$CLI" --json tuf custody-fixture renew-enterprise --stage "$STAGE/out" >/dev/null
sudo install -o root -g wheel -m 0644 "$STAGE/out/enterprise-authority/policy.json" "$SUPPORT/enterprise-authority/policy.json"
echo "ok: enterprise policy renewed"
cp -R .enclave-local/dist/tuf/repo "$STAGE/repo"
"$CLI" --json tuf migrate-canonical --keys .enclave-local/tuf-keys/keys.json --repo "$STAGE/repo" >/dev/null
sudo /opt/enterprise/enclave/bin/mcp-enclave --profile L2 --json tuf refresh --repo "$STAGE/repo"
echo "ok: UID 702 refreshed to re-signed metadata (staged in $STAGE)"
