#!/usr/bin/env bash
# B8.2 / WL-01 step 4: admit and run the five models on the installed L2
# fixture fleet, through installed UID 701 and the real client gateway.
#
#   scripts/b8-installed-models.sh <store-dir>
#
# <store-dir> is the `store` folder publish-fixture-models.sh printed (one
# finalized manifest per model). The seeds must be running
# (packaging/macos/fixture-seeds.sh in another terminal).
#
# Per class, smallest first: `sudo mcp-enclave model admit --manifest`
# (CAS downloads from the seeds and hydrates under a custody key lease; the
# runner binds), then `mcp-enclave model run` as the console user, without
# sudo, through the gateway. Receipts (sealed handles and labels only, never
# model output) go to target/b8-models-<UTC>/. Run WITHOUT sudo.
#
# REFERENCE=1 runs the reference packages instead (AR, diffusion, JEPA: the
# classes whose byte-level reference engines serve at L2), with the empty
# prompts those engines require. They need no MLX worker, so they exercise
# the whole installed delivery and gateway path on a release build.
set -uo pipefail
cd "$(dirname "$0")/.."
E=/opt/enterprise/enclave/bin/mcp-enclave
[ "$(id -u)" != 0 ] || { echo 'b8-installed-models.sh: run without sudo' >&2; exit 2; }
[ $# -eq 1 ] && [ -d "$1" ] || { echo 'usage: scripts/b8-installed-models.sh <store-dir>' >&2; exit 2; }
STORE=$1
OUT=target/b8-models-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT"
N=32
# LLaDA's 16-position block: what the alpha measured, and what fits the 10 s
# L2 ceiling with margin (owner decision 2026-12-01; len 32 left about 0.5 s).
N_DIFFUSION=16

AR_PROMPT='<|im_start|>system
Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON.<|im_end|>
<|im_start|>user
Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
'
SSM_PROMPT='User: Classify the support ticket priority as routine, important, urgent or critical. Reply with one word. Ticket: Production database is down and customers cannot log in.

Assistant:'
SPEC_PROMPT='<|im_start|>user
Classify the support ticket priority as routine, important, urgent or critical. Reply with one word. Ticket: Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
<think>

</think>

'
DIFF_PROMPT='<|startoftext|><|start_header_id|>user<|end_header_id|>

Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON. Ticket: Production database is down and customers cannot log in.<|eot_id|><|start_header_id|>assistant<|end_header_id|>

'

# The staged manifest declaring <class>.
manifest_for() {
  # Manifests are staged at their target paths (models/<id>/...).
  for m in $(find "$STORE" -type f -name '*.json'); do
    if /usr/bin/python3 -I -c 'import json,sys;sys.exit(json.load(open(sys.argv[1])).get("execution_class")!=sys.argv[2])' "$m" "$1" 2>/dev/null; then
      echo "$m"; return 0
    fi
  done
  return 1
}

failures=0
CLASSES="AR_CAUSAL RECURRENT_SSM_TTT JEPA_EBM_WORLD_PLANNER SPECULATIVE_OR_RECURRENT_DEPTH DISCRETE_DIFFUSION"
[ "${REFERENCE:-0}" = 1 ] && CLASSES="AR_CAUSAL JEPA_EBM_WORLD_PLANNER DISCRETE_DIFFUSION"
for class in $CLASSES; do
  case $class in
    AR_CAUSAL) prompt=$AR_PROMPT ;;
    RECURRENT_SSM_TTT) prompt=$SSM_PROMPT ;;
    SPECULATIVE_OR_RECURRENT_DEPTH) prompt=$SPEC_PROMPT ;;
    DISCRETE_DIFFUSION) prompt=$DIFF_PROMPT ;;
    *) prompt= ;;
  esac
  n=$N; [ "$class" = DISCRETE_DIFFUSION ] && n=$N_DIFFUSION
  [ "${REFERENCE:-0}" = 1 ] && prompt=
  status=PASS
  t0=$(date -u +%s)
  if ! manifest=$(manifest_for "$class"); then
    status=NO_MANIFEST
  elif ! sudo "$E" --profile L2 --json model admit --class "$class" --manifest "$manifest" >"$OUT/$class.admit.json" 2>&1; then
    status=ADMIT_FAILED
  elif ! "$E" --profile L2 --json model run --class "$class" --prompt "$prompt" --n "$n" >"$OUT/$class.run.json" 2>&1; then
    status=RUN_FAILED
  fi
  t1=$(date -u +%s)
  printf 'start_unix=%s end_unix=%s elapsed_s=%s status=%s\n' "$t0" "$t1" "$((t1 - t0))" "$status" >"$OUT/$class.timing"
  printf '%-32s %-12s %ss\n' "$class" "$status" "$((t1 - t0))" | tee -a "$OUT/summary.txt"
  [ "$status" = PASS ] || failures=$((failures + 1))
done
sudo "$E" --profile L2 --json daemon status >"$OUT/status.json" 2>&1 || true
echo "receipts: $OUT"
[ "$failures" -eq 0 ] || { echo "[FAIL] $failures class(es)" >&2; exit 1; }
echo "[PASS] all classes ($CLASSES) admitted and ran on the installed fleet through the gateway"
