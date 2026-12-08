#!/usr/bin/env bash
# B9.1 step 6 (B4 item 5, R13): lifecycle measurements on the installed L2
# fleet. For each event, with SmolLM2 admitted: the supervisor's wipe
# fan-out per daemon (WIPE_FANOUT_TARGET, microseconds from the event),
# any kill or failure, and the least it takes to serve again.
#
#   scripts/b9-1-lifecycle.sh <store-dir> before <lock|sleep|logout|reboot>
#   (do the event)
#   scripts/b9-1-lifecycle.sh <store-dir> after  <lock|sleep|logout|reboot>
#
# Run WITHOUT sudo, at the unlocked console.
# State and receipts: target/b9-1-lifecycle/ (no model output recorded).
set -uo pipefail
cd "$(dirname "$0")/.."
E=/opt/enterprise/enclave/bin/mcp-enclave
LOG=/var/log/enclave/supervisor.log
OUT=target/b9-1-lifecycle
[ "$(id -u)" != 0 ] || { echo 'run without sudo' >&2; exit 2; }
[ $# -eq 3 ] && [ -d "$1" ] || { echo 'usage: b9-1-lifecycle.sh <store-dir> before|after lock|sleep|logout|reboot' >&2; exit 2; }
STORE=$1 WHEN=$2 EV=$3
case $EV in lock|sleep|logout|reboot) ;; *) echo "unknown event $EV" >&2; exit 2;; esac
MANIFEST="$STORE/models/smollm2-135m/enclave-model.manifest.json"
[ -f "$MANIFEST" ] || { echo "missing $MANIFEST" >&2; exit 2; }
mkdir -p "$OUT"
PROMPT='<|im_start|>system
Classify the support ticket priority as routine, important, urgent or critical. Reply in JSON.<|im_end|>
<|im_start|>user
Production database is down and customers cannot log in.<|im_end|>
<|im_start|>assistant
'
code_of() { sed -n 's/^error: [A-Z0-9]*: \([A-Z0-9_]*\).*/\1/p' "$1" | head -n 1; }
run() { local name=$1; shift; "$E" --profile L2 --json model run --class AR_CAUSAL --prompt "$PROMPT" --n 32 "$@" >"$OUT/$EV-$name.json" 2>&1; }
admit() { sudo "$E" --profile L2 --json model admit --class AR_CAUSAL --manifest "$MANIFEST" >"$OUT/$EV-$1.json" 2>&1; }
say() { printf '%s\n' "$*" | tee -a "$OUT/summary.txt"; }

sudo -v || exit 1
if [ "$WHEN" = before ]; then
  echo "== $EV: admit SmolLM2 (Touch ID) and check it serves"
  admit admit-before || { echo "admit failed: $(code_of "$OUT/$EV-admit-before.json")" >&2; exit 1; }
  run run-before || { echo "run failed: $(code_of "$OUT/$EV-run-before.json")" >&2; exit 1; }
  sudo wc -l <"$LOG" | tr -d ' ' >"$OUT/$EV.mark"
  date -u +%s >"$OUT/$EV.t0"
  case $EV in
    lock)   echo "Now lock the screen (Ctrl-Cmd-Q), wait 10 s, unlock, then run: scripts/b9-1-lifecycle.sh <store-dir> after lock" ;;
    sleep)  echo "Now sleep the Mac (Apple menu > Sleep), wait 30 s, wake it, unlock, then run 'after sleep'." ;;
    logout) echo "Now log out (Shift-Cmd-Q), log back in, open Terminal, cd to the repo, then run 'after logout'." ;;
    reboot) echo "Now restart the Mac, log in, open Terminal, cd to the repo, then run 'after reboot'." ;;
  esac
  exit 0
fi

[ -f "$OUT/$EV.mark" ] || { echo "run 'before $EV' first" >&2; exit 2; }
MARK=$(cat "$OUT/$EV.mark")
# After a reboot the log may have been rotated or restarted; read it whole.
NOW=$(sudo wc -l <"$LOG" | tr -d ' ')
[ "$NOW" -ge "$MARK" ] || MARK=0
sudo tail -n +"$((MARK + 1))" "$LOG" | grep -E 'WIPE_FANOUT|SUPERVISOR_WIPE' >"$OUT/$EV-wipe.log"
say ""
say "== $EV ($(date -u +%FT%TZ))"
if [ -s "$OUT/$EV-wipe.log" ]; then
  awk '/WIPE_FANOUT_TARGET uid=/{
         for(i=1;i<=NF;i++){split($i,a,"="); v[a[1]]=a[2]}
         printf "   uid %s trigger %s done %.1f ms ok %s\n", v["uid"], v["trigger"], v["done_us"]/1000, v["ok"]
       }
       /WIPE_FANOUT_TARGET_(KILLED|FAILED)|SUPERVISOR_WIPE/{print "   " $0}' "$OUT/$EV-wipe.log" | tee -a "$OUT/summary.txt"
else
  say "   no wipe fan-out lines in supervisor.log"
fi

# The least it takes to serve again: A1, then the A2 lease, then A3, then re-admit.
echo "== $EV: serving again. Approve sheets as they appear (Touch ID; for A3 also touch the key)."
if run serve-a1; then say "   serves with no ceremony (A1)"
else
  a1=$(code_of "$OUT/$EV-serve-a1.json")
  if run serve-a2 --lease; then say "   A1 refused ($a1); serves after the A2 lease (Touch ID)"
  else
    a2=$(code_of "$OUT/$EV-serve-a2.json")
    if run serve-a3 --reveal; then say "   A1 refused ($a1), A2 refused ($a2); serves after an A3 reveal"
    else
      a3=$(code_of "$OUT/$EV-serve-a3.json")
      if admit readmit && run serve-readmit; then say "   A1 ($a1), A2 ($a2), A3 ($a3) refused; serves after re-admission"
      else say "   FAIL: does not serve again (A1 $a1, A2 $a2, A3 $a3, re-admit $(code_of "$OUT/$EV-readmit.json") $(code_of "$OUT/$EV-serve-readmit.json"))"; exit 1
      fi
    fi
  fi
fi
echo "receipts: $OUT/summary.txt"
