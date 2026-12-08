#!/bin/sh
# Run the installed L2 fixture fleet's model seeds and capability issuer
# (B8.2; crates/mcp-enclave/src/fixture_models.rs) in the foreground.
#
# The signed distribution config routes installed CAS to 127.0.0.1-8:443:
# CAS's sandbox allows egress only to 443 and 4433. macOS reserves ports
# below 1024 on a specific address for root, so this runs the seeds under
# sudo, on loopback only. Seeds 1-7 need loopback aliases (until reboot).
# Stop with Ctrl-C. Run from the repository WITHOUT sudo.
set -eu
cd "$(dirname "$0")/../.."
CLI=.enclave-local/dist/bin/mcp-enclave
DIR=.enclave-local/custody-fixture
[ "$(id -u)" != 0 ] || { echo 'fixture-seeds.sh: run without sudo' >&2; exit 2; }
[ -f "$DIR/dev-seed/ports.json" ] || { echo "fixture-seeds.sh: no fixture seeds in $DIR (tuf custody-fixture seed-config)" >&2; exit 2; }
for n in 2 3 4 5 6 7 8; do
  ifconfig lo0 | grep -q "inet 127.0.0.$n " || sudo ifconfig lo0 alias "127.0.0.$n" up
done
exec sudo "$CLI" __dev-seed "$DIR"
