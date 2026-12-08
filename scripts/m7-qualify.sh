#!/usr/bin/env bash
# M7 alpha qualification (docs/L1_ALPHA_ROADMAP.md): one run, fetch ->
# package -> suites -> five-model smoke, from a clean worktree of HEAD.
# Checkpoints are verified offline against their pins (fetch them first with
# scripts/fetch-trained-model.py); everything else is rebuilt and repackaged
# from source into target/m7-<UTC time>. Every model artifact is required:
# a missing one fails instead of skipping.
#
# Usage: RWKV_VOCAB=path/to/rwkv_vocab_v20230424.txt scripts/m7-qualify.sh
#   RWKV_VOCAB  the RWKV World vocabulary from rwkv-0.8.32-py3-none-any.whl
#               (convert-rwkv7.py pins its SHA-256)
#   M7_KEEP_BUILD=1  keep the run's build folder and worktree for debugging
#   PROFILE     L1 (default, the alpha) or L2 (the beta, B9): the smoke runs
#               at that profile, and L2 adds the L2 custody, swarm and dev
#               authority suites. L2 delivers every model through the dev
#               seeds, which serve only on AC power with Low Power Mode off.
#   INSTALLED=1 (with PROFILE=L2; B9) also qualifies the installed fleet: it
#               must have been built (packaging/macos/build.sh) and installed
#               from exactly this commit with no tracked changes
#               (BUILD-SOURCE.json); then verify-install, the five real models,
#               the refusal checks and the MLX worker identity check run
#               against it. Needs sudo and the operator at the console (Touch
#               ID for each admit).
#   MODELS_STORE  installed mode: the store published for the real models
#               (publish-fixture-models.sh), as for b8-installed-models.sh
#   REFS_STORE    installed mode: the reference-package store, as for
#               b8-installed-refusals.sh
# Takes about 40 minutes on an M1 Pro; LLaDA's admission is 12 of them.
# On exit the run's own build folder (about 13 GB) and its worktree are
# removed; the logs, status, digests, smoke results and packages stay.
set -uo pipefail
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VOCAB="${RWKV_VOCAB:?set RWKV_VOCAB to rwkv_vocab_v20230424.txt}"
HEAD=$(git -C "$REPO" rev-parse HEAD)
PROFILE="${PROFILE:-L1}"
case "$PROFILE" in L1|L2) ;; *) echo "PROFILE must be L1 or L2" >&2; exit 2 ;; esac
INSTALLED="${INSTALLED:-0}"
if [ "$INSTALLED" = 1 ]; then
    [ "$PROFILE" = L2 ] || { echo "INSTALLED=1 qualifies the L2 beta: set PROFILE=L2" >&2; exit 2; }
    for s in "${MODELS_STORE:-}" "${REFS_STORE:-}"; do
        [ -n "$s" ] && [ -d "$s" ] || { echo "INSTALLED=1 needs MODELS_STORE and REFS_STORE (absolute store directories)" >&2; exit 2; }
    done
fi
if [ "$PROFILE" = L2 ] && { pmset -g batt | grep -F "Battery Power" >/dev/null \
        || pmset -g | grep -E "lowpowermode[[:space:]]+1" >/dev/null; }; then
    echo "L2 needs AC power with Low Power Mode off (the dev seeds pause otherwise)" >&2; exit 2
fi
M="$REPO/target/m7-$(date -u +%Y%m%dT%H%M%SZ)"
SRC="$M/src"; T="$M/t"; CT="$M/cargo"; L="$M/logs"
mkdir -p "$T" "$L"
STATUS="$M/status.txt"
note() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$STATUS"; }
step() {  # step <name> <cmd...>: log output, record PASS/FAIL, keep going
    local name="$1"; shift
    local t0=$SECONDS
    if "$@" >"$L/$name.log" 2>&1; then note "PASS $name ($((SECONDS - t0)) s)"; else note "FAIL $name ($((SECONDS - t0)) s) see logs/$name.log"; fi
}
note "M7 qualification at $HEAD in $M (profile $PROFILE)"
cleanup() {
    [ "${M7_KEEP_BUILD:-0}" = 1 ] && return 0
    cd "$REPO" || return 0
    # Only this run's own folders, never anything outside $M.
    case "$CT" in "$REPO"/target/m7-*/cargo) rm -rf "$CT" ;; esac
    # The installed steps write their receipts under the worktree; keep them.
    if [ -d "$SRC/target" ]; then
        for r in "$SRC"/target/b8-*; do [ -d "$r" ] && mkdir -p "$M/receipts" && cp -R "$r" "$M/receipts/"; done
    fi
    if [ -d "$SRC" ]; then
        git -C "$REPO" worktree remove --force "$SRC" >>"$L/worktree.log" 2>&1 || true
    fi
    git -C "$REPO" worktree prune >>"$L/worktree.log" 2>&1 || true
    note "CLEANUP removed the build folder and worktree"
}
trap cleanup EXIT

git -C "$REPO" worktree add --detach "$SRC" "$HEAD" >"$L/worktree.log" 2>&1 || { note "FAIL worktree"; exit 1; }
[ -z "$(git -C "$SRC" status --porcelain)" ] && note "PASS clean worktree" || note "FAIL worktree not clean"
ln -s "$T" "$SRC/target"
for d in phase4-trained-mlx qwen3-0.6b eagle3-qwen3-0.6b vjepa2-vitl llada-8b-instruct; do ln -s "$REPO/target/$d" "$T/$d"; done
mkdir -p "$T/rwkv7-0.1b" "$T/reports"
ln -s "$REPO/target/rwkv7-0.1b/RWKV-x070-World-0.1B-v2.8-20241210-ctx4096.pth" "$T/rwkv7-0.1b/"

# 1. Fetch: every checkpoint (and companion file) against its pinned size and SHA-256.
for m in smollm2 rwkv7 qwen3 eagle3 vjepa2 llada; do
    step "fetch-$m" python3 -I "$REPO/scripts/fetch-trained-model.py" "$m" --offline
done

# 2. Build from the clean worktree.
cd "$SRC"
export CARGO_TARGET_DIR="$CT"
step build-cli cargo build --locked -p mcp-enclave --features simulation --bins
step build-worker cargo build --locked -p enclave-model-runnerd --features mlx-native --bin enclave-mlx-worker
PACK="$CT/debug/enclave-pack"
export depot_MLX_WORKER="$CT/debug/enclave-mlx-worker"

# 3. Convert and package all five with this build. Licences are the model
# cards' at the pinned revisions (Hugging Face `license:` tags, checked
# 2026-11-19); each permits redistribution, so L2 peers may seed them.
step convert-rwkv7 python3 -I scripts/convert-rwkv7.py "$T/rwkv7-0.1b/RWKV-x070-World-0.1B-v2.8-20241210-ctx4096.pth" "$VOCAB" "$T/rwkv7-0.1b/rwkv7-0.1b.safetensors"
step pack-smollm2 "$PACK" --class AR_CAUSAL --hf-llama "$T/phase4-trained-mlx" --model-id smollm2-135m --license-spdx Apache-2.0 --allow-p2p-seeding --out-dir "$T/smollm2-pack"
step pack-rwkv7 "$PACK" --class RECURRENT_SSM_TTT --weights "$T/rwkv7-0.1b/rwkv7-0.1b.safetensors" --model-id rwkv7-0_1b --anchor-mix-alpha 0.25 --license-spdx Apache-2.0 --allow-p2p-seeding --out-dir "$T/rwkv7-pack"
step pack-eagle3 "$PACK" --class SPECULATIVE_OR_RECURRENT_DEPTH --hf-eagle3-target "$T/qwen3-0.6b" --eagle3-head "$T/eagle3-qwen3-0.6b" --model-id qwen3-0_6b-eagle3 --license-spdx "Apache-2.0 AND MIT" --allow-p2p-seeding --out-dir "$T/eagle3-pack"
step pack-vjepa2 "$PACK" --class JEPA_EBM_WORLD_PLANNER --hf-vjepa2 "$T/vjepa2-vitl" --model-id vjepa2-vitl --license-spdx MIT --allow-p2p-seeding --out-dir "$T/vjepa2-pack"
# The deadline is the profile's ceiling: 20 s at L1, 10 s at L2 (FS-701, R24).
LLADA_DEADLINE_MS=20000; [ "$PROFILE" = L2 ] && LLADA_DEADLINE_MS=10000
step pack-llada "$PACK" --target-model llada-8b --model-id llada-8b-instruct --hf-llada "$T/llada-8b-instruct" --diffusion-deadline-ms "$LLADA_DEADLINE_MS" --license-spdx MIT --allow-p2p-seeding --out-dir "$T/llada-pack"
for p in smollm2 rwkv7 eagle3 vjepa2 llada; do
    for f in "$T/$p-pack"/*.safetensors "$REPO/target/$p-pack"/*.safetensors; do printf '%s  %s\n' "$(shasum -a 256 "$f" | cut -c1-64)" "$f"; done
done >"$M/package-digests.txt" 2>&1

# 4. Suites. Every artifact is required: a missing one fails instead of skipping.
export depot_REQUIRE_SMOLLM2=1 depot_REQUIRE_RWKV7=1 depot_REQUIRE_QWEN3=1 depot_REQUIRE_EAGLE3=1 \
    depot_REQUIRE_VJEPA2=1 depot_REQUIRE_LLADA=1 depot_REQUIRE_MLX=1 \
    depot_REQUIRE_REFUSAL_MATRIX=1 depot_REQUIRE_CANCELLATION=1
step suite-runner cargo test --locked -p enclave-model-runnerd
step suite-custody-track-c cargo test --locked -p enclave-custody-vaultd --features simulation --test reveal_record --test a2_lease --test l1_biometric_enrollment
step suite-custody-display-frame cargo test --locked -p enclave-custody-vaultd --features simulation --lib display_frame
step suite-runtime-track-c cargo test --locked -p enclave-agent-runtime --test track_c_turn
step suite-dev-envelope cargo test --locked -p mcp-enclave --features simulation --lib dev_envelope
if [ "$PROFILE" = L2 ]; then
    # B4-B6 and B7 in software: chained ceremony, factor matrix, namespace
    # custody (Option C, leases, key absent), authenticated delivery, and
    # the dev OIDC and enterprise membership authorities.
    step suite-l2-chained cargo test --locked -p enclave-custody-vaultd --features simulation --test chained_ceremony --test factor_matrix
    step suite-l2-namespace cargo test --locked -p enclave-custody-vaultd --features simulation --lib cas_namespace_tests
    step suite-l2-delivery cargo test --locked -p enclave-swarm-syncd --test quic_download --test l2_swarm
    step suite-l2-stream-errors cargo test --locked -p enclave-swarm-syncd --lib stream_error
    step suite-l2-dev-authorities cargo test --locked -p mcp-enclave --features simulation --lib -- dev_oidc dev_enterprise
fi

# 5. One five-model smoke run at $PROFILE on the fresh packages.
step smoke env PROFILE="$PROFILE" MCP_ENCLAVE="$CT/debug/mcp-enclave" \
    AR_PACKAGE_DIR="$T/smollm2-pack" SSM_PACKAGE_DIR="$T/rwkv7-pack" SPEC_PACKAGE_DIR="$T/eagle3-pack" \
    DIFF_PACKAGE_DIR="$T/llada-pack" WORLD_PACKAGE_DIR="$T/vjepa2-pack" \
    scripts/l1-alpha-smoke.sh "$M/smoke"

# 6. Installed mode (B9): the installed fleet, built and installed from HEAD.
installed_provenance() {
    /usr/bin/python3 -I - "/Library/Application Support/EnterpriseEnclave/BUILD-SOURCE.json" "$HEAD" <<'PY'
import json, sys
path, head = sys.argv[1:3]
src = json.load(open(path))
print(json.dumps(src))
if src.get("commit") != head:
    sys.exit(f"installed package is from {src.get('commit')}, not {head}")
if src.get("tracked_changes") is not False:
    sys.exit("installed package was built with tracked changes")
PY
}
# verify-install's browser check is a recorded open gate (OAuth deferred);
# every other check must pass.
verify_installed() {
    local out; out=$(sudo sh "$SRC/packaging/macos/verify-install.sh" 2>&1); printf '%s\n' "$out"
    ! printf '%s\n' "$out" | grep '^FAIL' | grep -v -i 'browser' | grep -q .
}
if [ "$INSTALLED" = 1 ]; then
    step installed-provenance installed_provenance
    step installed-verify verify_installed
    step installed-models "$SRC/scripts/b8-installed-models.sh" "$MODELS_STORE"
    step installed-refusals "$SRC/scripts/b8-installed-refusals.sh" "$REFS_STORE"
    step installed-worker-identity "$SRC/scripts/b8-installed-worker-identity.sh" "$MODELS_STORE"
fi
note "DONE"
