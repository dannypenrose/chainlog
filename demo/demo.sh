#!/usr/bin/env bash
# Demo: build a log, verify it, tamper with one line, watch verify catch it.
# Run from the repo root. Uses `chainlog` if installed, else `python3 -m chainlog`.
set -euo pipefail

cd "$(dirname "$0")/.."
if command -v chainlog >/dev/null 2>&1; then
  CL=(chainlog)
else
  export PYTHONPATH="$PWD${PYTHONPATH:+:$PYTHONPATH}"
  CL=(python3 -m chainlog)
fi

WORK=demo/work
rm -rf "$WORK" && mkdir -p "$WORK"
LOG="$WORK/run.jsonl"

step() { printf '\n\033[1m$ %s\033[0m\n' "$*"; sleep "${DEMO_PAUSE:-1}"; }

step "# an agent run, recorded one record at a time"
for i in 1 2 3 4 5; do
  "${CL[@]}" append "$LOG" --json "{\"kind\":\"tool_call\",\"tool\":\"bash\",\"args\":{\"cmd\":\"step $i\"}}" >/dev/null
done
step "chainlog verify $LOG"
"${CL[@]}" verify "$LOG"

step "# someone rewrites history: change 'step 3' to 'rm -rf ~'"
step "sed -i.bak 's/step 3/rm -rf ~/' $LOG"
sed -i.bak 's/step 3/rm -rf ~/' "$LOG" && rm -f "$LOG.bak"

step "chainlog verify $LOG"
set +e
"${CL[@]}" verify "$LOG"
code=$?
set -e
echo "exit code: $code"
