#!/bin/sh
# Multi-host verification matrix: copy the static binary + harness to each
# target via remotecmd, run the threat harness there. Seccomp arch behavior,
# userns availability, cgroup delegation and landlock ABI are host-sensitive.
#
# remotecmd caveat (found 2026-11-30): the daemon holds the cp destination fd.
# Root-caused and fixed upstream (remotecmd-cli@749d273: parallel transfers
# over 5 MiB never closed the writer) — keep this workaround until fleet
# daemons run a release with the fix.
# open after copy, so a freshly copied binary is ETXTBSY. Copy to a staging
# name and mv on-target — mv is NOT enough — the leaked fd follows the inode. cp on-target creates a fresh inode with no writers.
set -u
cd "$(dirname "$0")/.."
# No default targets: point CELL_TARGETS at your own hosts, space-separated.
TARGETS="${CELL_TARGETS:-}"
BIN="${CELL_STATIC:-/tmp/cell-static}"
if [ ! -x "$BIN" ]; then
    echo "missing static binary at $BIN" >&2; exit 1
fi
if [ -z "$TARGETS" ]; then
    echo "set CELL_TARGETS to a space-separated host list (remotecmd target names)" >&2; exit 1
fi

for t in $TARGETS; do
    echo "=== $t"
    remotecmd-cli cp --target "$t" --src "$BIN" --dst /tmp/.cell-staging >/dev/null 2>&1
    remotecmd-cli cp --target "$t" --src tests/threat.sh --dst /tmp/.cell-threat-staging >/dev/null 2>&1
    rcx "$t" "cp /tmp/.cell-staging /tmp/cell-static; cp /tmp/.cell-threat-staging /tmp/cell-threat.sh; chmod +x /tmp/cell-static /tmp/cell-threat.sh; rm -f /tmp/.cell-staging /tmp/.cell-threat-staging; echo KERNEL=\$(uname -r); echo CPU=\$(lscpu 2>/dev/null | grep 'Model name' | head -1 | sed 's/  */ /g' | cut -c1-60); cd /tmp && CELL_BIN_OVERRIDE=/tmp/cell-static timeout 240 sh /tmp/cell-threat.sh 2>/dev/null | grep -E '^(pass=|---)' ; echo SMOKE=\$(/tmp/cell-static run -- echo ok 2>&1 | head -c 120)" 2>/dev/null \
      | python3 -c "
import json,sys
try:
    print(json.load(sys.stdin)['stdout'])
except Exception as e:
    print('  rcx-parse-fail:', e)
"
done
