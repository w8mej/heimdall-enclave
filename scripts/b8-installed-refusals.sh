#!/usr/bin/env bash
# WL-01 step 4 (refusal half) on the installed L2 fleet: mutated manifests
# and artifacts must refuse through installed `model admit`, before or at
# UID 701's bind. Uses the reference packages already published and
# hydrated by scripts/b8-installed-models.sh (REFERENCE=1).
#
#   scripts/b8-installed-refusals.sh <store-dir>
#
# A positive control (the signed AR manifest) must admit first, so an
# environment failure can never pass as a refusal. Each mutation must then
# fail with its specific code (one case only requires some refusal and
# records it). Receipts go to target/b8-refusals-<UTC>/. Run WITHOUT sudo.
#
# Not covered here (reference packages have neither): companion order and
# runtime identity; those need the real checkpoints.
set -uo pipefail
cd "$(dirname "$0")/.."
E=/opt/enterprise/enclave/bin/mcp-enclave
[ "$(id -u)" != 0 ] || { echo 'b8-installed-refusals.sh: run without sudo' >&2; exit 2; }
[ $# -eq 1 ] && [ -d "$1" ] || { echo 'usage: scripts/b8-installed-refusals.sh <store-dir>' >&2; exit 2; }
STORE=$1
AR="$STORE/models/ref-ar-causal/enclave-model.manifest.json"
DIFF="$STORE/models/ref-discrete-diffusion/enclave-model.manifest.json"
for m in "$AR" "$DIFF"; do [ -f "$m" ] || { echo "missing $m" >&2; exit 2; }; done
OUT=target/b8-refusals-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p "$OUT/manifests"

# mutate <name> <python expression over the manifest dict `m`>
mutate() {
  /usr/bin/python3 -I - "$AR" "$DIFF" "$OUT/manifests/$1.json" "$2" <<'PY'
import json, sys
ar, diff, out, expr = sys.argv[1:5]
m = json.load(open(ar)); d = json.load(open(diff))
exec(expr)
open(out, "w").write(json.dumps(m, separators=(",", ":")))
PY
}
mutate bytes 'm["output_caps"]["max_output_bytes"] = 4095'
mutate class_declaration 'm["execution_class"] = "DISCRETE_DIFFUSION"'
mutate artifact_swap 'm["artifact"] = d["artifact"]'
mutate unknown_root 'r = "ab" * 32; m["artifact"]["blake3"] = r; m["artifact"]["cas_uri"] = m["artifact"]["cas_uri"].replace(m["artifact"]["cas_uri"].split("/")[3].split("?")[0], r)'
mutate identity_swap 'm["model_id"] = "ref-jepa-ebm-world-planner"'

failures=0
# case <name> <class> <manifest> <expected code, or "ok", or "refuse">
case_() {
  name=$1 class=$2 manifest=$3 want=$4
  if sudo "$E" --profile L2 --json model admit --class "$class" --manifest "$manifest" >"$OUT/$name.out" 2>&1; then
    got=ADMITTED
  else
    got=$(sed -n 's/^error: [A-Z0-9]*: \([A-Z0-9_]*\).*/\1/p' "$OUT/$name.out" | head -n 1)
    got=${got:-UNKNOWN_FAILURE}
  fi
  case "$want:$got" in
    ok:ADMITTED) verdict=PASS ;;
    refuse:ADMITTED|refuse:UNKNOWN_FAILURE|refuse:IPC_*) verdict=FAIL ;;
    refuse:*) verdict=PASS ;;
    *) [ "$got" = "$want" ] && verdict=PASS || verdict=FAIL ;;
  esac
  printf '%-20s %-34s %-34s %s\n' "$name" "want=$want" "got=$got" "$verdict" | tee -a "$OUT/summary.txt"
  [ "$verdict" = PASS ] || failures=$((failures + 1))
}

case_ positive_control AR_CAUSAL "$AR" ok
if grep -q 'FAIL$' "$OUT/summary.txt"; then
  echo "[FAIL] the signed manifest did not admit; no refusal below would mean anything" >&2; exit 1
fi
case_ bytes AR_CAUSAL "$OUT/manifests/bytes.json" MODEL_MANIFEST_UNSIGNED
case_ class_flag JEPA_EBM_WORLD_PLANNER "$AR" EXECUTION_CLASS_MISMATCH
case_ class_declaration DISCRETE_DIFFUSION "$OUT/manifests/class_declaration.json" refuse
case_ artifact_swap AR_CAUSAL "$OUT/manifests/artifact_swap.json" MODEL_MANIFEST_UNSIGNED
case_ unknown_root AR_CAUSAL "$OUT/manifests/unknown_root.json" ROOT_NOT_IN_SIGNED_TARGETS
case_ identity_swap AR_CAUSAL "$OUT/manifests/identity_swap.json" MODEL_MANIFEST_UNSIGNED
echo "receipts: $OUT"
[ "$failures" -eq 0 ] || { echo "[FAIL] $failures case(s)" >&2; exit 1; }
echo "[PASS] every mutation refused on the installed fleet"
