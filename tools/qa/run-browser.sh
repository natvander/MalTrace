#!/usr/bin/env bash
# Usage: run-browser.sh <width> <portbase> <outdir> [suite...]
# Runs each Playwright suite sequentially at one width; writes <outdir>/<width>/<suite>.log and a summary line per suite.
W=$1; P=$2; OUT=$3; shift 3
cd "C:/Users/evand/Downloads/maltrace blackhat/MalTrace" || exit 1
export NODE_PATH=C:/Users/evand/AppData/Local/Temp/opencode/node_modules
export CHROME_PATH="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
mkdir -p "$OUT/$W"
SUITES=("$@")
if [ ${#SUITES[@]} -eq 0 ]; then
  SUITES=(analysis-mode auto-compare-browser benchmark code-highlight code-index-library compare compare-consolidation compare-evidence compare-explain compare-insights compare-regressions compare-workspace demo-center dynamic-analysis encyclopedia encyclopedia-v40 evidence-graph evidence-inspector evidence-persistence glass-workspace intel-workspace investigation library-v59 match-summary process-graph public-bookmarks public-compare reference-library replay sandbox-import sandbox-session sandbox-workspace settings-browser static-workbench threat-intel ui-redesign v39-browser workspace-audit yara-browser demo-pe-tools)
fi
i=0
for s in "${SUITES[@]}"; do
  port=$((P+i)); i=$((i+1))
  start=$(date +%s)
  if [ "$s" = compare-regressions ]; then
    MT_TEST_WIDTH=$W MT_TEST_PORT=$port timeout 900 node --test "tests/$s.cjs" > "$OUT/$W/$s.log" 2>&1
  else
    MT_TEST_WIDTH=$W MT_TEST_PORT=$port timeout 900 node "tests/$s.cjs" > "$OUT/$W/$s.log" 2>&1
  fi
  rc=$?
  echo "$W $s rc=$rc $(( $(date +%s)-start ))s" >> "$OUT/summary-$W.txt"
done
echo "$W DONE" >> "$OUT/summary-$W.txt"
