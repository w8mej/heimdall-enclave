#!/usr/bin/env bash
# B8.4 on the installed L2 fleet: B4 (chained A3 reveal and its refusals) and
# B6 (key absent), the installed counterpart of `track-c-ceremony.sh --l2-p2`.
#
#   scripts/b8-installed-ceremonies.sh <store-dir>
#   ONLY=locked scripts/b8-installed-ceremonies.sh <store-dir>   (admit + lock step)
#
# Interactive: run at the unlocked console, on AC power, YubiKey plugged in,
# WITHOUT sudo (it asks for sudo for admit and the custody restart). Every
# step that unplugs the key comes last: a key removal ends custody's hold on
# the key until custody restarts (CC-02), so the script restarts custody and
# re-admits after each. Custody allows three A3 ceremonies per 60 s; the
# script waits between them. Receipts (digests and factors only, never
# model output) go to target/b8-ceremonies-<UTC>/.
set -uo pipefail
cd "$(dirname "$0")/.."
E=/opt/enterprise/enclave/bin/mcp-enclave
[ "$(id -u)" != 0 ] || { echo 'b8-installed-ceremonies.sh: run without sudo' >&2; exit 2; }
[ $# -eq 1 ] && [ -d "$1" ] || { echo 'usage: scripts/b8-installed-ceremonies.sh <store-dir>' >&2; exit 2; }
MANIFEST="$1/models/smollm2-135m/enclave-model.manifest.json"
[ -f "$MANIFEST" ] || { echo "missing $MANIFEST" >&2; exit 2; }
OUT=target/b8-ceremonies-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"
PROMPT='<|im_start|>system
Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON.<|im_end|>
<|im_start|>user
Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
'
failures=0

step() { printf '\n== %s\n' "$*"; }
pause() { printf '%s\n   Press Return when ready. ' "$*"; read -r _; }
code_of() { sed -n 's/^error: [A-Z0-9]*: \([A-Z0-9_]*\).*/\1/p' "$1" | head -n 1; }
verdict() { printf '%-22s %-60s %s\n' "$1" "$2" "$3" | tee -a "$OUT/summary.txt"; [ "$3" = PASS ] || failures=$((failures + 1)); }
run() { local name=$1; shift; "$E" --profile L2 --json model run --class AR_CAUSAL --prompt "$PROMPT" --n 32 "$@" >"$OUT/$name.json" 2>&1; }
# The A3 rate gate: at most three ceremonies per rolling 60 s.
gate() { echo "   (waiting 25 s for custody's A3 rate limit)"; sleep 25; }

admit() {
  sudo "$E" --profile L2 --json model admit --class AR_CAUSAL --manifest "$MANIFEST" >"$OUT/$1.json" 2>&1
}

expect_ok() {
  local name=$1 what=$2; shift 2
  if run "$name" "$@"; then verdict "$name" "$what" PASS
  else verdict "$name" "$what: got $(code_of "$OUT/$name.json")" FAIL; fi
}

# expect_refused <name> <what> <ERE of acceptable codes> <model run args...>
expect_refused() {
  local name=$1 what=$2 want=$3; shift 3
  if run "$name" "$@"; then verdict "$name" "$what: it succeeded" FAIL; return; fi
  local got; got=$(code_of "$OUT/$name.json")
  # ANY: a specific refusal, never a bare transport failure or no code.
  if [ "$want" = ANY ] && [ -n "$got" ] && ! printf '%s' "$got" | grep -Eq '^IPC_'; then verdict "$name" "$what: $got" PASS
  elif printf '%s' "$got" | grep -Eq "^($want)$"; then verdict "$name" "$what: $got" PASS
  else verdict "$name" "$what: want $want, got ${got:-UNKNOWN}" FAIL; fi
}

restart_custody() {
  step "Restart custody (the key removal ended its hold on the key)"
  sudo launchctl kickstart -k system/com.enterprise.enclave.custody
  sleep 15
}

step "Setup: admit SmolLM2 (one Touch ID for the A2 read lease)"
pause "A Touch ID sheet appears: approve it with your finger."
if admit admit; then verdict admit "SmolLM2 admitted" PASS
else verdict admit "did not admit: $(code_of "$OUT/admit.json")" FAIL
  echo "[FAIL] every later step needs the admitted model" >&2; exit 1; fi

# ONLY=locked: admit, then only the screen-lock refusal.
if [ "${ONLY:-}" = locked ]; then
  step "B4 refusal: lock the screen during the sheet"
  pause "When the reveal's Touch ID sheet appears, lock the screen (Ctrl-Cmd-Q), then unlock."
  expect_refused refuse-locked "screen locked during the ceremony" ANY --reveal
  echo "receipts: $OUT"
  [ "$failures" -eq 0 ] || { echo "[FAIL] $failures step(s)" >&2; exit 1; }
  echo "[PASS] the lock refusal on the installed fleet"; exit 0
fi

step "B4: A2 lease, generate, A3 reveal"
pause "Two sheets: Touch ID for the lease, then Touch ID and a YubiKey touch for the reveal. The output shows only in the secure sheet."
expect_ok lease-and-reveal "lease (A2), then the chained A3 reveal" --lease --reveal
gate

step "B4 refusal: cancel the Touch ID sheet"
pause "When the reveal's Touch ID sheet appears, click Cancel. Do not touch the key."
expect_refused refuse-cancel "cancelled sheet" 'TOUCH_ID_CANCELLED' --reveal
gate

step "B4 refusal: lock the screen during the sheet"
pause "When the reveal's sheet appears, lock the screen (Ctrl-Cmd-Q), then unlock."
# The lock wipes every daemon at once; whichever stops the ceremony first
# names the refusal (custody, the runtime turn or the helper's sheet).
expect_refused refuse-locked "screen locked during the ceremony" ANY --reveal
gate

step "B4 refusal: YubiKey touch timeout"
pause "Approve the Touch ID sheet, then do NOT touch the YubiKey; wait about 10 s."
expect_refused refuse-key-timeout "no key touch" 'YUBIKEY_[A-Z_]*|CEREMONY_BUDGET_EXCEEDED|HID_[A-Z_]*|CTAP[A-Z0-9_]*' --reveal
gate

step "B6: key absent"
pause "Unplug the YubiKey now and leave it out."
expect_ok absent-a1 "A1 model run with the key unplugged"
pause "Next: Touch ID for the A2 lease (no key)."
expect_ok absent-lease "A2 lease with the key unplugged" --lease
gate
pause "Next: a Touch ID sheet for the A3 reveal. Approve it; the key is out, so it must refuse."
expect_refused absent-reveal "A3 reveal with the key unplugged" 'FIDO_USB_SELECTION_REVOKED|YUBIKEY_[A-Z_]*|HID_[A-Z_]*|[A-Z_]*ABSENT[A-Z_]*' --reveal
pause "Plug the YubiKey back in."
restart_custody

step "B4 refusal: pull the key mid-ceremony"
pause "Approve the Touch ID sheet, then pull the YubiKey out before touching it."
expect_refused refuse-removed "key pulled mid-ceremony" 'YUBIKEY_[A-Z_]*|HID_[A-Z_]*|FIDO_[A-Z_]*|[A-Z_]*WIPED|[A-Z_]*REMOVED[A-Z_]*|CAS_KEY_LEASE_REVOKED[A-Z_]*' --reveal
pause "Plug the YubiKey back in."
restart_custody

step "Recovery: the reveal works again after the restart"
pause "Touch ID, then touch the YubiKey."
expect_ok recovered-reveal "A3 reveal after re-plug and custody restart" --reveal

echo
echo "receipts: $OUT"
[ "$failures" -eq 0 ] || { echo "[FAIL] $failures step(s)" >&2; exit 1; }
echo "[PASS] B4 and B6 on the installed fleet"
