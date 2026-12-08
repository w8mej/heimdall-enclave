#!/usr/bin/env bash
# WL-01 step 4 (runtime identity) on the installed L2 fleet: the runner must
# refuse an MLX worker that is not its pinned build.
#
#   scripts/b8-installed-worker-identity.sh <store-dir>
#
# 1. Positive control: admit and run AR_CAUSAL; the adapter log must show
#    MLX_WORKER_IDENTITY cdhash=<the pinned cdhash>.
# 2. Mutant: a copy of the bundled worker, re-signed ad hoc without the
#    hardened runtime (same code and identifier, different cdhash), replaces
#    it. Admitting the model again must refuse MLX_WORKER_IDENTITY_REJECTED.
# 3. The original worker is put back (also on any failure or interrupt),
#    and the model must admit and run again.
#
# Uses the store published for scripts/b8-installed-models.sh. Run WITHOUT
# sudo; it asks for sudo itself. Receipts go to target/b8-worker-identity-<UTC>/.
set -uo pipefail
cd "$(dirname "$0")/.."
E=/opt/enterprise/enclave/bin/mcp-enclave
W=/opt/enterprise/enclave/bin/enclave-mlx-worker
LOG=/var/log/enclave/adapter/adapter.log
[ "$(id -u)" != 0 ] || { echo 'b8-installed-worker-identity.sh: run without sudo' >&2; exit 2; }
[ $# -eq 1 ] && [ -d "$1" ] || { echo 'usage: scripts/b8-installed-worker-identity.sh <store-dir>' >&2; exit 2; }
STORE=$1
MANIFEST="$STORE/models/smollm2-135m/enclave-model.manifest.json"
[ -f "$MANIFEST" ] || { echo "missing $MANIFEST" >&2; exit 2; }
[ -f "$W" ] || { echo "missing $W" >&2; exit 2; }
OUT=target/b8-worker-identity-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"
# The batch's AR prompt and length: the AR output grammar needs room to
# close its JSON document (8 bytes refuse GRAMMAR_INCOMPLETE).
PROMPT='<|im_start|>system
Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON.<|im_end|>
<|im_start|>user
Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
'

cdhash() { codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }
code_of() { sed -n 's/^error: [A-Z0-9]*: \([A-Z0-9_]*\).*/\1/p' "$1" | head -n 1; }
admit() { sudo "$E" --profile L2 --json model admit --class AR_CAUSAL --manifest "$MANIFEST" >"$OUT/$1.admit.out" 2>&1; }
run() { "$E" --profile L2 --json model run --class AR_CAUSAL --prompt "$PROMPT" --n 32 >"$OUT/$1.run.out" 2>&1; }
log_tail() { sudo tail -n 400 "$LOG" | grep -E 'MLX_WORKER_IDENTITY' | tail -n "$2" >"$OUT/$1.identity.log"; }

PINNED=$(cdhash "$W")
cp "$W" "$OUT/original"
echo "pinned worker cdhash: $PINNED" | tee "$OUT/summary.txt"

restore() {
  if [ "$(cdhash "$W")" != "$PINNED" ]; then
    sudo install -o root -g wheel -m 0755 "$OUT/original" "$W" && echo "restored the original worker" | tee -a "$OUT/summary.txt"
  fi
}
trap restore EXIT INT TERM

verdict() { printf '%-18s %-40s %s\n' "$1" "$2" "$3" | tee -a "$OUT/summary.txt"; [ "$3" = PASS ]; }
failures=0

# 1. Positive control.
if admit control && run control; then
  log_tail control 3
  if grep -q "MLX_WORKER_IDENTITY cdhash=$PINNED" "$OUT/control.identity.log"; then
    verdict control "admitted, ran, worker $PINNED verified" PASS || failures=$((failures + 1))
  else
    verdict control "ran, but no verified-worker log line" FAIL; failures=$((failures + 1))
  fi
else
  verdict control "did not admit and run (see $OUT/control.*)" FAIL
  echo "[FAIL] the positive control failed; a refusal below would mean nothing" >&2; exit 1
fi

# 2. Mutant worker: same code and identifier, different cdhash.
cp "$W" "$OUT/mutant"
codesign -f -s - -i com.enterprise.enclave.mlx-worker "$OUT/mutant" >/dev/null 2>&1
MUTANT=$(cdhash "$OUT/mutant")
if [ -z "$MUTANT" ] || [ "$MUTANT" = "$PINNED" ]; then
  echo "[FAIL] could not make a worker with a different cdhash" >&2; exit 1
fi
echo "mutant worker cdhash: $MUTANT" | tee -a "$OUT/summary.txt"
sudo install -o root -g wheel -m 0755 "$OUT/mutant" "$W"
if admit mutant; then
  got=ADMITTED
  run mutant || got=$(code_of "$OUT/mutant.run.out")
else
  got=$(code_of "$OUT/mutant.admit.out")
fi
log_tail mutant 2
if [ "$got" = MLX_WORKER_IDENTITY_REJECTED ]; then
  verdict mutant "refused $got" PASS || true
else
  verdict mutant "want MLX_WORKER_IDENTITY_REJECTED got=${got:-UNKNOWN}" FAIL; failures=$((failures + 1))
fi

# 3. Restore, then the model admits and runs again.
restore
if admit restored && run restored; then
  verdict restored "admitted and ran on the original worker" PASS || true
else
  verdict restored "did not admit and run (see $OUT/restored.*)" FAIL; failures=$((failures + 1))
fi
echo "receipts: $OUT"
[ "$failures" -eq 0 ] || { echo "[FAIL] $failures case(s)" >&2; exit 1; }
echo "[PASS] the installed runner refuses a worker that is not its pinned build"
