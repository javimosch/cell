#!/bin/sh
# tests/exec.sh — cell exec: a command entering a running jail gets what the
# payload has (namespaces, root, environment, cgroup, no_new_privs,
# seccomp) and nothing of the host's; exit codes pass through; bad targets
# and --strict-writes jails are refused. Exit 0 iff all pass.
set -u
cd "$(dirname "$0")/.."
CELL=${CELL_BIN_OVERRIDE:-./build/cell}
fails=0; ok() { echo "ok   $1"; }; ko() { echo "FAIL $1"; fails=$((fails+1)); }
J=""; trap 'kill $J 2>/dev/null' EXIT
$CELL run --quiet --no-audit --hostname jailx --env-set MARK=inside -- sh -c 'echo secret-in-jail > /tmp/f; exec sleep 30' & J=$!
i=0; while [ $i -lt 50 ] && [ -z "$(cat /proc/$J/task/$J/children 2>/dev/null)" ]; do sleep 0.1; i=$((i+1)); done; sleep 0.3
P=$(cut -d' ' -f1 /proc/$J/task/$J/children)
o=$($CELL exec $J -- sh -c 'echo $(hostname) $MARK $(cat /tmp/f)'); [ "$o" = "jailx inside secret-in-jail" ] && ok "enters the jail: its hostname, environment and /tmp" || ko "enter: $o"
[ "$($CELL exec $P -- hostname)" = jailx ] && ok "by the payload's pid too" || ko "payload pid"
[ "$($CELL exec $J -- sh -c 'ls /proc | grep -c "^[0-9]*$"')" -le 6 ] && ok "inside the jail's pid namespace (host processes invisible)" || ko "pidns"
M=$(mktemp -d /tmp/cell-exec-XXXXXX); touch $M/host-marker
$CELL exec $J -- test ! -e $M/host-marker && ok "the host filesystem is unreachable" || ko "host fs visible"
rm -f $M/host-marker; rmdir $M
st=$($CELL exec $J -- cat /proc/self/status); echo "$st" | grep -q "NoNewPrivs:.1" && echo "$st" | grep -q "Seccomp:.2" && ok "no_new_privs and seccomp filter applied" || ko "nnp/seccomp: $(echo "$st" | grep -E 'NoNewPrivs|Seccomp')"
for n in user mnt pid uts ipc; do [ "$(readlink /proc/$P/ns/$n)" = "$($CELL exec $J -- readlink /proc/self/ns/$n)" ] || ko "ns $n differs"; done; ok "same user, mnt, pid, uts, ipc namespaces as the payload"
$CELL exec $J -- sleep 4.31 & sleep 0.8; E=$(pgrep -n -f "^sleep 4.31$")
[ -n "$E" ] && [ "$(cat /proc/$E/cgroup)" = "$(cat /proc/$P/cgroup)" ] && ok "in the payload's cgroup (seen from the host)" || ko "cgroup: exec $(cat /proc/$E/cgroup 2>&1) payload $(cat /proc/$P/cgroup)"
# limits: an entering command is held to the jail's memory cap (only where
# cgroups are delegated; otherwise a visible skip)
$CELL run --quiet --no-audit --mem 64M -- sleep 20 & L=$!
i=0; while [ $i -lt 50 ] && [ -z "$(cat /proc/$L/task/$L/children 2>/dev/null)" ]; do sleep 0.1; i=$((i+1)); done; sleep 0.3
LP=$(cut -d' ' -f1 /proc/$L/task/$L/children); LCG=$(cut -d: -f3 /proc/$LP/cgroup)
if [ "$(cat /sys/fs/cgroup$LCG/memory.max 2>/dev/null)" = 67108864 ] && command -v python3 >/dev/null; then
  $CELL exec $L -- python3 -c 'x = bytearray(200 * 1024 * 1024)' 2>/dev/null; rc=$?
  [ $rc = 137 ] && grep -q "oom_kill [1-9]" /sys/fs/cgroup$LCG/memory.events && ok "the jail's 64 MiB cap kills an entering command that takes 200 MB" || ko "memory cap: rc=$rc $(cat /sys/fs/cgroup$LCG/memory.events 2>&1 | tr '\n' ' ')"
else
  echo "skip memory cap: cgroups are not delegated here"
fi
kill $L 2>/dev/null
o=$($CELL exec $J -- script -qfec 'tty; ls /dev/pts | grep -c "^[0-9]"' /dev/null </dev/null | tr -d '\r')
[ "$(echo "$o" | head -1)" = /dev/pts/0 ] && [ "$(echo "$o" | tail -1)" = 1 ] && ok "a pty can be made in the jail, from its own devpts (host terminals not visible)" || ko "pty: $o"
$CELL exec $J -- sh -c 'exit 7'; [ $? = 7 ] && ok "exit code passes through" || ko "exit code"
$CELL exec $J -- /no/such >/dev/null 2>&1; [ $? = 127 ] && ok "missing command: 127" || ko "127"
$CELL exec $$ -- true >/dev/null 2>&1; [ $? = 92 ] && ok "a process that is not a jail: refused (92)" || ko "non-jail"
$CELL run --quiet --no-audit --strict-writes -- sleep 10 & S=$!; sleep 0.8
$CELL exec $S -- true >/dev/null 2>&1; [ $? = 85 ] && ok "a --strict-writes jail is refused (85)" || ko "strict-writes"
kill $S 2>/dev/null
[ $fails -eq 0 ] && echo PASS || { echo "$fails failed"; exit 1; }
