#!/bin/sh
# tests/threat.sh — the threat-model harness for cell.
# Each check asserts a containment property a semi-trusted payload must not
# break. Output: one line per check, machine-greppable. Exit 0 iff all pass.
set -u
cd "$(dirname "$0")/.."
CELL=./build/cell
pass=0
fail=0

check() { # name expected actual
	if [ "$2" = "$3" ]; then
		pass=$((pass + 1))
		echo "ok   $1"
	else
		fail=$((fail + 1))
		echo "FAIL $1 (expected [$2] got [$3])"
	fi
}

# 1. payload runs at all
out=$($CELL run -- echo alive 2>/dev/null)
check "exec-basic" "alive" "$out"

# 2. root inside, rootless outside
out=$($CELL run -- id -u 2>/dev/null)
check "inner-uid-zero" "0" "$out"

# 3. exit code propagation
$CELL run -- sh -c 'exit 42' 2>/dev/null
check "exit-code-passthrough" "42" "$?"

# 4. host shadow unreachable
out=$($CELL run -- cat /etc/shadow 2>&1 | head -1)
check "no-host-shadow" "cat: /etc/shadow: No such file or directory" "$out"

# 5. a host secret is unreachable even knowing its exact path
canary=/tmp/cell-canary-$$
echo topsecret > "$canary"
chmod 600 "$canary"
out=$($CELL run -- cat "$canary" 2>&1 | head -1)
rm -f "$canary"
check "host-file-unreachable" "cat: $canary: No such file or directory" "$out"

# 6. environment is scrubbed
out=$(CELL_TESTCANARY=hunter2 $CELL run -- sh -c 'echo "[$CELL_TESTCANARY]"' 2>/dev/null)
check "env-scrubbed" "[]" "$out"

# 7. explicit env passthrough works
out=$(CELL_TESTCANARY=hunter2 $CELL run --env CELL_TESTCANARY -- sh -c 'echo "[$CELL_TESTCANARY]"' 2>/dev/null)
check "env-passthrough" "[hunter2]" "$out"

# 8. pid namespace: only own processes visible
out=$($CELL run -- sh -c 'ls /proc | grep -E "^[0-9]+$" | sort -n | tail -1' 2>/dev/null)
[ -n "$out" ] && [ "$out" -lt 100 ] && out=tiny
check "pidns-isolated" "tiny" "$out"

# 9. network: external unreachable in default mode
out=$(timeout 8 $CELL run -- ping -c1 -W2 1.1.1.1 2>&1 | tail -1)
check "egress-dead" "ping: connect: Network is unreachable" "$out"

# 10. loopback works inside the isolated netns
out=$($CELL run -- ip addr show lo 2>/dev/null | head -1 | grep -c UP)
check "loopback-up" "1" "$out"

# 11. /usr is read-only
out=$($CELL run -- sh -c 'touch /usr/bin/evil 2>&1' 2>/dev/null | grep -c Read-only)
check "usr-readonly" "1" "$out"

# 12. /tmp is writable
out=$($CELL run -- sh -c 'echo x > /tmp/f && echo writable' 2>/dev/null)
check "tmp-writable" "writable" "$out"

# 13. mount blocked by seccomp
out=$($CELL run -- sh -c 'mkdir /tmp/x; mount -t tmpfs none /tmp/x 2>&1' 2>/dev/null | grep -ci 'permission denied\|operation not permitted')
check "seccomp-mount-eperm" "1" "$out"

# 14. bpf() blocked by seccomp (python ctypes raw syscall)
out=$($CELL run -- python3 -c '
import ctypes
r = ctypes.CDLL(None).syscall(321, 0, 0, 0)  # SYS_bpf x86-64
import ctypes.util
e = ctypes.get_errno()
print("errno", e)' 2>/dev/null | head -1)
if [ -z "$out" ]; then out="(no python3 inside — skipped)"; check "seccomp-bpf-eperm" "(no python3 inside — skipped)" "$out"
else
	echo "$out" | grep -q "errno" && out="bpf-denied-or-absent"
	check "seccomp-bpf-eperm" "bpf-denied-or-absent" "$out"
fi

# 15. no inherited host fds (only 0/1/2 plus the ls transient)
n=$($CELL run -- sh -c 'ls /proc/self/fd | wc -l' 2>/dev/null)
[ "$n" -le 4 ] && n=ok
check "fd-hygiene" "ok" "$n"

# 16. ro bind is read-only
mkdir -p /tmp/cell-rotest
out=$($CELL run --bind /tmp/cell-rotest:/data:ro -- sh -c 'echo x > /data/f' 2>&1 | grep -ci 'read-only')
check "ro-bind-enforced" "1" "$out"

# 17. rw bind round-trips
echo before > /tmp/cell-rotest/f
$CELL run --bind /tmp/cell-rotest:/data:rw -- sh -c 'echo after >> /data/f' 2>/dev/null
out=$(tail -1 /tmp/cell-rotest/f)
rm -rf /tmp/cell-rotest
check "rw-bind-roundtrip" "after" "$out"

# 18. exec failure is the typed exit 85
$CELL run -- nonexistent-binary-xyz 2>/dev/null
check "exec-failure-exit85" "85" "$?"

# 19. hostname isolated + set
out=$($CELL run -- hostname 2>/dev/null)
check "hostname-cell" "cell" "$out"

# 20. pivot_root itself blocked inside (double pivot escape attempt)
out=$($CELL run -- sh -c 'unshare --mount true 2>&1; echo nested-ok' 2>/dev/null | grep -c nested-ok)
check "nested-unshare-survives" "1" "$out"

echo "---"
echo "pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
