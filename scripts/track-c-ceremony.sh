#!/usr/bin/env bash
# Track C: the L1 Touch ID ceremony on real hardware, in the development fleet.
#
# Run at the unlocked Mac console, after scripts/pin-local-build.sh. You will
# be asked for Touch ID three times; each sheet says what it is for:
#   1. "[Enrollment] Register this Mac's Touch ID for L1 custody"  (once per state dir)
#   2. "[A2] enclave://session/lease ..."     the 15-minute session lease
#   3. "[A3] enclave://reveal/model-output ..." the reveal of SmolLM2's sealed output
# After (3) the model output appears in the helper's secure sheet, not in this
# terminal. Cancel any sheet to see the refusal path instead.
#
# Usage: scripts/track-c-ceremony.sh [OUTPUT_DIR]
#        scripts/track-c-ceremony.sh --l2-enroll [OUTPUT_DIR]
#        scripts/track-c-ceremony.sh --l2-p2 [OUTPUT_DIR]
#
# --l2-enroll (L2 beta, physical session P1: B1.3 and B3): with the YubiKey
# plugged in, read its capabilities (no touch, no PIN), then enroll it at L2:
# Touch ID and a key touch to begin, the dev inventory receipt, Touch ID and
# a key touch to activate, then a restart that must restore custody without
# re-enrolling. A key that would demand its FIDO2 PIN is refused before any
# touch (L2 never reads a PIN). The enrolled state stays in L2_STATE
# (default /private/tmp/tcl2) for session P2.
#   AR_PACKAGE_DIR  real SmolLM2 package (default: target/smollm2-pack)
#   depot_MLX_WORKER  native worker (default: target/debug/enclave-mlx-worker)
#
# --l2-p2 (L2 beta, physical session P2: B4, B5, B6 and the Option C check),
# on the P1 state in L2_STATE. Interactive; it pauses before each step.
#   Setup: creates the dev OIDC authority (you choose its passphrase), installs
#     its root-owned session record (one sudo), and runs the authority in
#     this terminal, where A4 sign-ins are typed.
#   B5: admitting SmolLM2 provisions the L2 model namespace key, an A4: the
#     passphrase (60 s), then Touch ID and a key touch within 10 s. Then the authenticated download (about 10 min).
#   B4 + Option C: one Touch ID for the A2 lease (model reads, no key touch),
#     then Touch ID and a key touch for the A3 reveal. Then the refusals:
#     cancel Touch ID, wrong key (if you have one), remove the key mid-
#     ceremony, lock the screen.
#   B6: with the key unplugged, the A2 lease still works (Touch ID only) and
#     the A3 reveal refuses for the absent key.
#
# Receipts and journals land in OUTPUT_DIR (default target/track-c-<UTC time>).
# No plaintext model output is written there.

set -euo pipefail
umask 077
MODE=l1
if [ "${1:-}" = "--l2-enroll" ]; then MODE=l2-enroll; shift; fi
if [ "${1:-}" = "--l2-p2" ]; then MODE=l2-p2; shift; fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}"
BIN="$TARGET_DIR/track-c/bin"
PIN_FILE="/Library/Application Support/EnterpriseEnclave/codesign-pins.json"
AR_PACKAGE_DIR="${AR_PACKAGE_DIR:-$TARGET_DIR/smollm2-pack}"
export depot_MLX_WORKER="${depot_MLX_WORKER:-$TARGET_DIR/debug/enclave-mlx-worker}"
readonly PROMPT='<|im_start|>system
Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON.<|im_end|>
<|im_start|>user
Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
'

for f in "$BIN/mcp-enclave" "$BIN/enclave-custody-vaultd" "$BIN/enclave-intent" "$BIN/enclave-pack" "$BIN/enclave-dev-oidc" "$depot_MLX_WORKER"; do
    [ -x "$f" ] || { echo "[FAIL] missing $f; run scripts/pin-local-build.sh (and build the MLX worker)" >&2; exit 2; }
done
[ -f "$PIN_FILE" ] || { echo "[FAIL] no root-owned pins at $PIN_FILE; run scripts/pin-local-build.sh" >&2; exit 2; }
ls "$AR_PACKAGE_DIR"/*.manifest.json "$AR_PACKAGE_DIR"/*.safetensors >/dev/null \
    || { echo "[FAIL] no SmolLM2 package in $AR_PACKAGE_DIR" >&2; exit 2; }

OUT="${1:-$TARGET_DIR/track-c-$MODE-$(date -u +%Y%m%dT%H%M%SZ)}"
[ -e "$OUT" ] && { echo "[FAIL] output directory already exists: $OUT" >&2; exit 2; }
mkdir -p "$OUT/receipts" "$OUT/inputs/assets" "$OUT/inputs/schemas" "$OUT/inputs/packaging/fido-mds"
OUT="$(cd "$OUT" && pwd -P)"
# Short private state path: UNIX socket paths are limited to 104 bytes.
if [ "$MODE" = l2-enroll ]; then
    PROFILE=L2
    STATE="${L2_STATE:-/private/tmp/tcl2}"
    [ -e "$STATE" ] && { echo "[FAIL] $STATE exists (an earlier enrollment); move it aside first" >&2; exit 2; }
    mkdir -m 700 "$STATE"
elif [ "$MODE" = l2-p2 ]; then
    PROFILE=L2
    STATE="${L2_STATE:-/private/tmp/tcl2}"
    [ -f "$STATE/asset-receipt.generation" ] || { echo "[FAIL] no P1 enrollment in $STATE; run --l2-enroll first" >&2; exit 2; }
else
    PROFILE=L1
    STATE="$(mktemp -d "$(cd /tmp && pwd -P)/tc.XXXXXX")"
fi

cp "$("$BIN/enclave-pack" --class DISCRIMINATIVE_RLCD --out-dir "$OUT/inputs" >/dev/null && ls "$OUT"/inputs/*.calib.jsonl)" \
    "$OUT/inputs/assets/calibration.corpus"
cp schemas/enclave.lock.toml "$OUT/inputs/schemas/"
cp packaging/fido-mds/yubico.json "$OUT/inputs/packaging/fido-mds/"

cli() {
    (cd "$OUT/inputs" && MCP_ENCLAVE_REAL_CUSTODY=1 MCP_ENCLAVE_INTENT_HELPER="$BIN/enclave-intent" \
        "$BIN/mcp-enclave" --dev --state-dir "$STATE" --profile "$PROFILE" --json "$@")
}
stop_fleet() {
    cli daemon stop >"$OUT/receipts/stop.json" 2>&1 || true
    [ -d "$STATE/log" ] && cp -R "$STATE/log" "$OUT/journals"
    # The L2 enrollment is kept for later sessions.
    [ "$MODE" = l1 ] && rm -rf "$STATE"
    return 0
}
trap stop_fleet EXIT

step() { printf '\n== %s\n' "$1"; }
# Start always launches the binaries just pinned. `daemon start` attaches to
# a fleet that is already running, so first stop any left over from an
# earlier session; otherwise custody keeps running superseded code and peers
# refuse it (PEER_CODESIGN_REJECTED, OSStatus -67034).
fresh_start() {
    cli daemon stop >"$OUT/receipts/stop-stale.json" 2>&1 || true
    run start daemon start
}
run() {  # run <name> <args...>: save the JSON receipt, show its status
    local name="$1"; shift
    if cli "$@" >"$OUT/receipts/$name.json" 2>&1; then
        echo "[OK] $name"
    else
        echo "[REFUSED] $name: $(tail -1 "$OUT/receipts/$name.json")"
        return 1
    fi
}

if [ "$MODE" = l2-enroll ]; then
    step "B1.3: the YubiKey's capabilities (no touch, no PIN, no credential)"
    if ! depot_HW=1 scripts/validate-custody-hardware.sh --diagnostic >"$OUT/receipts/diagnostic.json" 2>"$OUT/receipts/diagnostic.log"; then
        echo "[REFUSED] diagnostic: $(tail -1 "$OUT/receipts/diagnostic.log")"; exit 1
    fi
    field() { python3 -I -c 'import json,sys; v=json.loads(sys.stdin.read().splitlines()[-1]).get(sys.argv[1]); print(json.dumps(v) if isinstance(v,(list,dict,bool)) else v)' "$1" <"$OUT/receipts/diagnostic.json"; }
    AAGUID="$(field model_aaguid)"
    echo "[OK] AAGUID $AAGUID firmware $(field firmware) extensions $(field extensions) algorithms $(field algorithms) PIN set $(field client_pin_set) makeCredUvNotRqd $(field make_cred_uv_not_rqd)"
    step "Start the L2 fleet with real custody"
    fresh_start
    run policy vault dev-asset-policy --aaguid "$AAGUID"
    if [ "$(field l1_l2_enrollable_without_pin)" != true ]; then
        step "This key demands its FIDO2 PIN to create a credential; L2 never reads a PIN"
        echo "Expect an explicit refusal before any touch (YKD-01, R7):"
        run begin-refused vault enrollment-begin --pending-output "$OUT/receipts/pending.json" || true
        exit 1
    fi
    step "Touch ID, then touch the YubiKey: begin enrollment"
    run begin vault enrollment-begin --pending-output "$OUT/receipts/pending.json"
    run receipt vault dev-asset-receipt --pending "$OUT/receipts/pending.json" --receipt-output "$OUT/receipts/asset-receipt.json"
    step "Touch ID, then touch the YubiKey: activate"
    run activate vault enrollment-activate --receipt "$OUT/receipts/asset-receipt.json"
    run status-enrolled daemon status
    step "Restart: custody must restore the enrollment without re-enrolling"
    run stop-1 daemon stop
    run restart daemon start
    run status-restored daemon status
    grep -o 'profile=L2[^"]*' "$OUT/receipts/status-restored.json" | head -3
    echo "results: $OUT; enrolled state kept in $STATE for session P2"
    exit 0
fi

if [ "$MODE" = l2-p2 ]; then
    [ -t 0 ] || { echo "[FAIL] --l2-p2 is interactive; run it in a terminal" >&2; exit 2; }
    OIDC_DIR="$STATE/dev-oidc"
    IDENTITY="/Library/Application Support/EnterpriseEnclave/dev-oidc-broker-identity.json"
    # LAST_PAUSE lets a rate-limit retry repeat the step's own instruction.
    pause() { LAST_PAUSE="$1"; printf '\n>> %s\n   Press Return when ready. ' "$1"; read -r _; }
    # Custody allows 3 A3/A4 ceremonies in any rolling 60 s (in memory, so a
    # fleet restart clears it). PROMPTS holds the start times of this batch's
    # A3 steps: three run back to back, then rate_gate waits until all three
    # have left the window and starts a fresh batch of three.
    PROMPTS=()
    countdown() {  # countdown <seconds> <label>
        local left="$1"
        while [ "$left" -gt 0 ]; do printf '\r   %s: %2d s ' "$2" "$left"; sleep 1; left=$((left-1)); done
        printf '\r   %s: done.%30s\n' "$2" ''
    }
    rate_gate() {
        local now kept=() t
        now=$(date +%s)
        for t in ${PROMPTS[@]+"${PROMPTS[@]}"}; do [ $((now - t)) -lt 61 ] && kept+=("$t"); done
        PROMPTS=(${kept[@]+"${kept[@]}"})
        if [ "${#PROMPTS[@]}" -ge 3 ]; then
            countdown $((PROMPTS[${#PROMPTS[@]}-1] + 61 - now)) "3 key prompts done; rate limit clears in"
            PROMPTS=()
        fi
    }
    # attempt <name> <args...>: run one A3 step under the rate gate. A
    # PROMPT_RATE_LIMIT refusal shows no sheet, so wait it out, let the
    # operator get ready again and retry once; the step is never skipped.
    attempt() {
        local name="$1"; shift
        rate_gate
        PROMPTS+=("$(date +%s)")
        if run "$name" "$@"; then return 0; fi
        grep -F PROMPT_RATE_LIMIT "$OUT/receipts/$name.json" >/dev/null || return 1
        countdown 61 "Custody's prompt rate limit hit; retrying in"
        pause "Same step again. ${LAST_PAUSE:-Get ready}"
        PROMPTS=("$(date +%s)")
        run "$name" "$@"
    }
    expect_ok() {  # expect_ok <name> <args...>
        local name="$1"; shift
        attempt "$name" "$@" || { echo "[UNEXPECTED] $name should have succeeded"; FAILURES=$((FAILURES+1)); }
    }
    # expect_refused <name> <reason-regex> <args...>: the pass is a refusal
    # for the step's own reason. Any other refusal means the step never
    # exercised what it tests.
    expect_refused() {
        local name="$1" want="$2"; shift 2
        if attempt "$name" "$@"; then
            echo "[UNEXPECTED] $name should have been refused"; FAILURES=$((FAILURES+1))
        elif ! grep -E "$want" "$OUT/receipts/$name.json" >/dev/null; then
            echo "[UNEXPECTED] $name refused for another reason (expected $want)"; FAILURES=$((FAILURES+1))
        fi
    }
    # Unplugging the enrolled key revokes custody's USB selection for good
    # (CC-02: no late owner adoption; fast reinsertion recovery, YKD-05, stays
    # off). A fresh custody selects the key at start, so restart the fleet
    # after each test that unplugs it. A restart also unbinds the model;
    # re-admitting is quick (CAS keeps the download) and costs one Touch ID.
    restart_fleet() {  # restart_fleet <tag>
        echo "   Restarting the fleet so custody selects the key in the slot afresh..."
        cli daemon stop >"$OUT/receipts/stop-$1.json" 2>&1 || true
        run "restart-$1" daemon start
        PROMPTS=()
        pause "Re-admitting SmolLM2: one Touch ID for the read lease (no key touch)"
        run "readmit-$1" model admit --class AR_CAUSAL --manifest "$MANIFEST" --weights "$WEIGHTS" \
            || { echo "[UNEXPECTED] readmit-$1 should have succeeded"; FAILURES=$((FAILURES+1)); }
    }
    FAILURES=0
    MANIFEST="$(ls "$AR_PACKAGE_DIR"/*.manifest.json)"
    WEIGHTS="$(ls "$AR_PACKAGE_DIR"/*.safetensors)"
    RUN=(model run --class AR_CAUSAL --prompt "$PROMPT" --n 32)

    step "Setup: the dev OIDC authority (B5), separate from custody"
    if [ ! -f "$OIDC_DIR/signing.key" ]; then
        "$BIN/enclave-dev-oidc" init --dir "$OIDC_DIR"
    fi
    STAGED_ID="$(mktemp "${TMPDIR:-/tmp}/dev-oidc-identity.XXXXXX")"
    "$BIN/enclave-dev-oidc" identity --dir "$OIDC_DIR" >"$STAGED_ID"
    echo "Installing the root-owned session record custody admits (sudo):"
    sudo install -o root -g wheel -m 0644 "$STAGED_ID" "$IDENTITY"
    cp "$STAGED_ID" "$OUT/receipts/dev-oidc-identity.json"; rm -f "$STAGED_ID"
    # Serve in THIS terminal: the A4 passphrase prompt then appears where you
    # already are, with no window switch inside the 10 s ceremony. The script
    # reads the keyboard only at "Press Return" pauses and the authority only
    # during a step-up, so they never compete for input.
    rm -f "$OIDC_DIR/broker.sock"
    "$BIN/enclave-dev-oidc" serve --dir "$OIDC_DIR" &
    OIDC_PID=$!
    # Keep stop_fleet: replacing the trap left the fleet running after exit,
    # and the next session then attached to its stale binaries.
    trap 'kill "$OIDC_PID" 2>/dev/null; stop_fleet' EXIT
    for _ in $(seq 1 20); do [ -S "$OIDC_DIR/broker.sock" ] && break; sleep 0.5; done
    [ -S "$OIDC_DIR/broker.sock" ] && kill -0 "$OIDC_PID" 2>/dev/null \
        || { echo "[FAIL] the dev OIDC authority did not start (see above)" >&2; exit 1; }
    echo "[OK] authority ready (running in this terminal; stop any older serve window)"

    # L2 models arrive from the dev seeds, which serve only on AC power with
    # Low Power Mode off (FS-702 seeding conditions). Otherwise every chunk is
    # refused and admit fails as BAO_SLICE_CORRUPT (CHUNK_UNAVAILABLE).
    while pmset -g batt | grep -F "Battery Power" >/dev/null \
            || pmset -g | grep -E "lowpowermode[[:space:]]+1" >/dev/null; do
        pause "Seeds pause on battery or in Low Power Mode: plug in power and turn Low Power Mode off."
    done
    pause "YubiKey plugged in."
    step "Start the L2 fleet (restores the P1 enrollment)"
    fresh_start
    run status daemon status

    step "B5: admit SmolLM2. A4 namespace key: passphrase, Touch ID, key touch; then ~10 min download"
    cat <<EOF
  1. "Dev OIDC passphrase:" appears here: type it and press Return
     (up to 60 seconds)
  2. Then, within 10 seconds: Touch ID sheet, finger on the sensor;
  3. YubiKey blinks: touch it
EOF
    pause "Finger near Touch ID, key within reach"
    if ! run admit-a4 model admit --class AR_CAUSAL --manifest "$MANIFEST" --weights "$WEIGHTS"; then
        # Every later step runs the admitted model; stop rather than report noise.
        echo "[UNEXPECTED] admit-a4 should have succeeded; stopping (later steps need the model)"
        echo "results: $OUT"
        exit 1
    fi

    step "B4 + Option C: one Touch ID for the A2 lease (no key touch), then Touch ID + key touch for the A3 reveal"
    cat <<EOF
  Two Touch ID sheets come one after the other:
  1. Touch ID #1 (A2 lease for model reads): finger on the sensor. No key.
  2. Touch ID #2 (A3 reveal): finger on the sensor again,
  3. then the YubiKey blinks: touch it within 10 seconds.
  The output appears in the secure sheet, not here.
EOF
    pause "Finger near Touch ID, key within reach"
    expect_ok lease-and-reveal "${RUN[@]}" --lease --reveal
    pause "Read the sheet"

    step "B4 refusal: cancel the Touch ID sheet"
    pause "When the sheet appears, press Cancel"
    expect_refused refuse-cancel 'TOUCH_ID_CANCELLED' "${RUN[@]}" --reveal

    step "B4 refusal: wrong key"
    printf 'Do you have a second FIDO2 key that is not enrolled? [y/N] '; read -r SECOND
    if [ "$SECOND" = y ] || [ "$SECOND" = Y ]; then
        pause "Unplug the enrolled key and plug in the other key"
        restart_fleet wrong-key-in
        pause "Next: Touch ID, then touch the OTHER key when it blinks. It must refuse"
        expect_refused refuse-wrong-key 'YUBIKEY_|CREDENTIAL|ASSERTION|CTAP|HID_|AUTHENTICATOR_|FIDO_' "${RUN[@]}" --reveal
        pause "Unplug the other key and plug the enrolled key back in"
        restart_fleet wrong-key-out
    else
        echo "[SKIP] no second key: wrong-key refusal not exercised on hardware"
    fi

    step "B4 refusal: remove the key mid-ceremony"
    pause "Next: Touch ID, then when the key blinks pull it out instead of touching it"
    expect_refused refuse-removed 'YUBIKEY_|HID_|AUTHENTICATOR_|USB|FIDO_|DEVICE_REMOVED|WIPED' "${RUN[@]}" --reveal
    pause "Plug the key back in"
    restart_fleet removed

    step "B4 refusal: lock the screen during the ceremony"
    pause "When the Touch ID sheet appears, lock the screen (Ctrl-Cmd-Q), then unlock"
    expect_refused refuse-locked 'UI_OCCLUSION_ABORT|SCREEN_LOCK|TOUCH_ID_CANCELLED|REVOKED|ZEROIZ' "${RUN[@]}" --reveal

    step "B6: key absent"
    pause "Unplug the YubiKey and keep it out until told. Then: one Touch ID for the lease (key stays out)"
    expect_ok absent-lease "${RUN[@]}" --lease
    pause "Next: a Touch ID sheet for the A3 reveal. Approve it; the key stays out, so it must refuse"
    expect_refused absent-reveal 'YUBIKEY_|HID_|ABSENT|NOT_PRESENT|FIDO_USB_SELECTION_REVOKED' "${RUN[@]}" --reveal
    run status-absent daemon status
    pause "Plug the YubiKey back in"

    step "Receipts (no plaintext)"
    for r in "$OUT"/receipts/*.json; do printf '%s: %s\n' "$(basename "$r" .json)" "$(tail -1 "$r" | cut -c1-160)"; done
    echo "results: $OUT; unexpected outcomes: $FAILURES"
    [ "$FAILURES" = 0 ]
    exit $?
fi

step "Start the L1 fleet with real custody (SEP + Touch ID helper)"
fresh_start
step "Touch ID 1 of 3: register this Mac's Touch ID with custody"
run enroll vault enroll-biometric
step "Admit SmolLM2 (no prompt: ordinary inference is A1)"
run admit model admit --class AR_CAUSAL \
    --manifest "$(ls "$AR_PACKAGE_DIR"/*.manifest.json)" --weights "$(ls "$AR_PACKAGE_DIR"/*.safetensors)"
step "Touch ID 2 and 3: A2 session lease, then A3 reveal of the sealed output"
echo "The output appears in the secure sheet, not here."
run lease-and-reveal model run --class AR_CAUSAL --prompt "$PROMPT" --n 32 --lease --reveal
# The sheet lives only while custody holds its connection (at most 30 s):
# keep the fleet up until the operator has read it.
if [ -t 0 ]; then
    printf 'Read the "Enclave protected values" sheet, then press Return to stop the fleet. '
    read -r _ || true
fi
step "Receipts (no plaintext)"
cat "$OUT/receipts/lease-and-reveal.json"
echo
echo "results: $OUT"
