#!/bin/bash
# spike orchestrator: dispatch org-tagged jobs into per-job cells.
# usage: orchestrator.sh <jobs-dir> <state-dir> [egress-host]
# job files: <org>__<jobid>.sh — executed inside the jail with sh.
set -u
JOBS="$1"; STATE="$2"; EGRESS_HOST="${3:-github.com}"
mkdir -p "$STATE/workspaces" "$STATE/evidence" "$STATE/done"
CELL="${CELL:-$(command -v cell || echo /cell)}"
report="$STATE/orchestrator-report.jsonl"
echo '{"type":"orchestrator-start","ts":"'"$(date -u +%FT%TZ)"'"}' >> "$report"

pids=()
for job in "$JOBS"/*.sh; do
  base=$(basename "$job" .sh)
  org="${base%%__*}"
  ws="$STATE/workspaces/$org"
  ev="$STATE/evidence/$base.jsonl"
  mkdir -p "$ws"
  cp "$job" "$STATE/done/$base.sh"
  (
    "$CELL" run --bind "$ws":/work:rw --workdir /work \
      --bind "$STATE/done/$base.sh":/job.sh:ro \
      --audit "$ev" \
      --net proxy --egress-only "$EGRESS_HOST" \
      -- sh /job.sh > "$STATE/evidence/$base.stdout" 2> "$STATE/evidence/$base.stderr"
    rc=$?
    echo '{"type":"job-done","job":"'"$base"'","org":"'"$org"'","exit":'"$rc"',"ts":"'"$(date -u +%FT%TZ)"'"}' >> "$report"
  ) &
  pids+=($!)
done
for p in "${pids[@]}"; do wait "$p"; done
echo '{"type":"orchestrator-end","ts":"'"$(date -u +%FT%TZ)"'"}' >> "$report"
echo "orchestrator: all jobs done — report: $report"
