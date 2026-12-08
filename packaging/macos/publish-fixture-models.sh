#!/bin/sh
# Publish the five models to an installed L2 fixture fleet (B8.2, WL-01
# step 4). See crates/mcp-enclave/src/fixture_models.rs.
#
# Before: the package was built with the fixture seed config
# (`tuf custody-fixture seed-config`), installed, custody enrolled, and
# `sudo mcp-enclave --profile L2 tuf custody-fixture namespace-key` run once.
#
# 1. Without sudo: encrypt each model to the fixture seeds and sign its
#    target and finalized manifest into a staged copy of the repository.
# 2. sudo: put the manifests in CAS's store and push the metadata to UID 702.
#
# Then start the seeds (`mcp-enclave __dev-seed .enclave-local/custody-fixture`)
# and run `model admit --manifest` for each staged manifest.
#
# Model ids must differ: the weights target and manifest are named by id.
# PACKS overrides the package list ("CLASS:DIR ..."); each DIR holds one
# *.manifest.json and one *.safetensors. Run from the repository WITHOUT sudo.
set -eu
cd "$(dirname "$0")/../.."
CLI=.enclave-local/dist/bin/mcp-enclave
STORE=/opt/enterprise/enclave/cas
[ "$(id -u)" != 0 ] || { echo 'publish-fixture-models.sh: run without sudo' >&2; exit 2; }
[ -x "$CLI" ] || { echo "publish-fixture-models.sh: $CLI missing (build first)" >&2; exit 2; }
PACKS=${PACKS:-"AR_CAUSAL:target/smollm2-pack RECURRENT_SSM_TTT:target/rwkv7-pack SPECULATIVE_OR_RECURRENT_DEPTH:target/eagle3-pack JEPA_EBM_WORLD_PLANNER:target/vjepa2-pack DISCRETE_DIFFUSION:target/llada-pack-l2"}
STAGE=$(mktemp -d .enclave-local/models-publish.XXXXXXXX)
cp -R .enclave-local/dist/tuf/repo "$STAGE/repo"
for pack in $PACKS; do
  class=${pack%%:*}
  dir=${pack#*:}
  manifest=$(ls "$dir"/*.manifest.json)
  weights=$(ls "$dir"/*.safetensors)
  echo "== $class ($dir)"
  "$CLI" --json tuf custody-fixture publish-model --repo "$STAGE/repo" --store "$STAGE/store" \
    --class "$class" --manifest "$manifest" --weights "$weights"
done
# Manifest targets are paths (models/<id>/enclave-model.manifest.json):
# recreate each directory for UID 702, then install the file.
( cd "$STAGE/store" && find . -type f ) | while IFS= read -r rel; do
  rel=${rel#./}
  case "$rel" in *..*|/*) echo "publish-fixture-models.sh: unexpected path $rel" >&2; exit 1 ;; esac
  sudo install -d -o _enclavecas -g _enclavecas -m 0750 "$STORE/$(dirname "$rel")"
  sudo install -o _enclavecas -g _enclavecas -m 0640 "$STAGE/store/$rel" "$STORE/$rel"
done
sudo /opt/enterprise/enclave/bin/mcp-enclave --profile L2 --json tuf refresh --repo "$STAGE/repo"
echo "ok: published; manifests for model admit are in $STAGE/store"
