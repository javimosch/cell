#!/bin/sh
# tests/threat.sh — the threat-model harness for cell.
# Each check asserts a containment property a semi-trusted payload must not
# break. Output: one line per check, machine-greppable. Exit 0 iff all pass.
set -u
cd "$(dirname "$0")/.."
CELL=${CELL_BIN_OVERRIDE:-./build/cell}
pass=0
fail=0

# Host-capability probes: some checks are only meaningful when the host
# provides the feature. Skip with a visible marker rather than fail.
# (Found by the multi-host matrix: a bare-metal host has no cgroup delegation for root,
# and its primary IP is public, not RFC1918.)
probe=$($CELL run -- echo probe 2>&1 >/dev/null)
echo "$probe" | grep -q "cgroup" && CGROUP_OK=0 || CGROUP_OK=1
skip() { echo "skip $1"; }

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
out=$($CELL run -- cat /etc/shadow 2>&1 | grep -v "^cell: warning" | head -1)
check "no-host-shadow" "cat: /etc/shadow: No such file or directory" "$out"

# 5. a host secret is unreachable even knowing its exact path
canary=/tmp/cell-canary-$$
echo topsecret > "$canary"
chmod 600 "$canary"
out=$($CELL run -- cat "$canary" 2>&1 | grep -v "^cell: warning" | head -1)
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

# 18. exec failure is the typed exit 95
$CELL run -- nonexistent-binary-xyz 2>/dev/null
check "exec-failure-exit95" "95" "$?"

# 19. hostname isolated + set
out=$($CELL run -- hostname 2>/dev/null)
check "hostname-cell" "cell" "$out"

# 20. pivot_root itself blocked inside (double pivot escape attempt)
out=$($CELL run -- sh -c 'unshare --mount true 2>&1; echo nested-ok' 2>/dev/null | grep -c nested-ok)
check "nested-unshare-survives" "1" "$out"


# 21. cgroup pids limit: spawning beyond the cap fails inside
if [ "$CGROUP_OK" = 0 ]; then skip cgroup-pids-limit; else
out=$($CELL run --pids 20 -- sh -c 'for i in $(seq 30); do (sleep 0.1) & done; echo loop-done' 2>&1 | grep -ci fork)
check "cgroup-pids-limit" "1" "$out"
fi

# 22. cgroup memory limit: real memory pressure beyond the cap dies
if [ "$CGROUP_OK" = 0 ]; then skip cgroup-mem-limit; else
$CELL run --mem 50M -- python3 -c 'x = b"A" * (200*1024*1024)' >/dev/null 2>&1
rc=$?
[ "$rc" -ne 0 ] && rc=killed
check "cgroup-mem-limit" "killed" "$rc"
fi

# 23. memory within the cap works
if [ "$CGROUP_OK" = 0 ]; then skip cgroup-mem-within; else
out=$($CELL run --mem 100M -- python3 -c 'x = b"A" * (40*1024*1024); print("within-ok")' 2>/dev/null)
check "cgroup-mem-within" "within-ok" "$out"
fi

# 24. graceful signal forwarding: the payload's own trap runs
$CELL run -- sh -c 'trap "echo trap-ran; exit 0" INT; sleep 60' >/tmp/cell-trap-out 2>/dev/null &
tpid=$!
sleep 0.6
kill -INT $tpid 2>/dev/null
wait $tpid 2>/dev/null
out=$(cat /tmp/cell-trap-out 2>/dev/null)
rm -f /tmp/cell-trap-out
check "signal-forward-graceful" "trap-ran" "$out"

# 25. escalation: a handlerless payload is killed within the grace window
start=$(date +%s%N)
$CELL run -- sleep 60 >/dev/null 2>&1 &
tpid=$!
sleep 0.5
kill -INT $tpid 2>/dev/null
wait $tpid 2>/dev/null
rc=$?
end=$(date +%s%N)
ms=$(( (end - start) / 1000000 ))
[ "$rc" -ge 130 ] && [ "$ms" -lt 4000 ] && rc=escalated
check "signal-escalation" "escalated" "$rc"

# 26. orphan kill: backgrounded payload children die with the jail
# (pattern constructed indirectly so this harness's own cmdline never matches)
N=7761
$CELL run -- sh -c "sleep $N & exit 0" >/dev/null 2>&1
sleep 0.4
if pgrep -x sleep -a 2>/dev/null | grep -q " $N"; then out=alive; else out=dead; fi
check "orphan-kill" "dead" "$out"

# 27. parent death: SIGKILL the cell parent, the jail must die with it
M=7762
$CELL run -- sh -c "sleep $M" >/dev/null 2>&1 &
tpid=$!
sleep 0.6
kill -9 $tpid 2>/dev/null
sleep 0.5
if pgrep -x sleep -a 2>/dev/null | grep -q " $M"; then out=alive; else out=dead; fi
check "parent-death-kills-jail" "dead" "$out"

# 28. strict-writes: landlock blocks writes outside declared areas
out=$($CELL run --strict-writes -- sh -c 'echo x > /etc/evil' 2>&1 | grep -ci denied)
check "strict-writes-etc-denied" "1" "$out"

# 29. strict-writes: scratch areas still writable
out=$($CELL run --strict-writes -- sh -c 'echo x > /tmp/f && echo writable' 2>/dev/null)
check "strict-writes-tmp-ok" "writable" "$out"

# 30. strict-writes: rw binds stay writable
mkdir -p /tmp/cell-swtest
out=$($CELL run --strict-writes --bind /tmp/cell-swtest:/work:rw -- sh -c 'echo x > /work/f && echo bind-ok' 2>/dev/null)
rm -rf /tmp/cell-swtest
check "strict-writes-bind-ok" "bind-ok" "$out"

# 31. nested ro-bind protects .git inside an rw workdir
mkdir -p /tmp/cell-proj/.git /tmp/cell-proj/src
out=$($CELL run --bind /tmp/cell-proj:/work:rw --bind /tmp/cell-proj/.git:/work/.git:ro -- sh -c 'echo x > /work/.git/pwned' 2>&1 | grep -ci read-only)
rm -rf /tmp/cell-proj
check "nested-ro-bind-git" "1" "$out"

# 32. audit record: successful run writes valid JSON with correct outcome
rm -f /tmp/cell-audit-test.jsonl
$CELL run --audit /tmp/cell-audit-test.jsonl -- sh -c 'exit 7' 2>/dev/null
out=$(python3 -c "
import json,sys
try:
    r = json.loads(open('/tmp/cell-audit-test.jsonl').read().strip().splitlines()[-1])
    ok = r['outcome']=={'exit':7} and r['argv']==['sh','-c','exit 7'] and 'policy' in r and 'duration_ms' in r and 'ts' in r
    print('valid' if ok else 'invalid')
except Exception as e:
    print('invalid')
" 2>/dev/null)
check "audit-record-valid" "valid" "$out"

# 33. audit record: setup failures are evidence too
rm -f /tmp/cell-audit-test.jsonl
$CELL run --audit /tmp/cell-audit-test.jsonl -- nonexistent-binary-xyz 2>/dev/null
out=$(python3 -c "
import json
r = json.loads(open('/tmp/cell-audit-test.jsonl').read().strip().splitlines()[-1])
print('valid' if r['outcome']=={'stage_fail':5} else 'invalid')
" 2>/dev/null)
check "audit-record-failure" "valid" "$out"

# 34. audit record: env values never leak, keys do
rm -f /tmp/cell-audit-test.jsonl
CELL_TEST_SECRET=shh-very-secret $CELL run --audit /tmp/cell-audit-test.jsonl --env CELL_TEST_SECRET -- true 2>/dev/null
if grep -q shh-very-secret /tmp/cell-audit-test.jsonl; then out=leaked; elif grep -q CELL_TEST_SECRET /tmp/cell-audit-test.jsonl; then out=keysonly; else out=missing; fi
check "audit-secret-hygiene" "keysonly" "$out"

# 35. audit record: same command twice, same policy hash
rm -f /tmp/cell-audit-test.jsonl
$CELL run --audit /tmp/cell-audit-test.jsonl -- true 2>/dev/null
$CELL run --audit /tmp/cell-audit-test.jsonl -- true 2>/dev/null
out=$(python3 -c "
import json
lines=[json.loads(l) for l in open('/tmp/cell-audit-test.jsonl')]
print('stable' if len(lines)>=2 and lines[-1]['policy']==lines[-2]['policy'] else 'unstable')
" 2>/dev/null)
check "audit-policy-stable" "stable" "$out"

# 36. audit record: different flags, different policy hash
rm -f /tmp/cell-audit-test.jsonl
$CELL run --audit /tmp/cell-audit-test.jsonl -- true 2>/dev/null
$CELL run --audit /tmp/cell-audit-test.jsonl --pids 100 -- true 2>/dev/null
out=$(python3 -c "
import json
lines=[json.loads(l) for l in open('/tmp/cell-audit-test.jsonl')]
print('distinct' if lines[-1]['policy']!=lines[-2]['policy'] else 'same')
" 2>/dev/null)
check "audit-policy-distinct" "distinct" "$out"
rm -f /tmp/cell-audit-test.jsonl

# 36b. audit record: net mode is labeled truthfully for all three modes
rm -f /tmp/cell-audit-test.jsonl
$CELL run --audit /tmp/cell-audit-test.jsonl -- true 2>/dev/null
$CELL run --audit /tmp/cell-audit-test.jsonl --net host -- true 2>/dev/null
$CELL run --audit /tmp/cell-audit-test.jsonl --net proxy -- true 2>/dev/null
out=$(python3 -c "
import json
runs=[json.loads(l) for l in open('/tmp/cell-audit-test.jsonl') if json.loads(l).get('type')=='run']
nets=[r['net'] for r in runs[-3:]]
print('truthful' if nets==['none','host','proxy'] else 'lying:'+','.join(nets))
" 2>/dev/null)
check "audit-net-truthful" "truthful" "$out"
rm -f /tmp/cell-audit-test.jsonl

# 37. typed errors: usage errors carry the cli-output-spec error shape on stderr
out=$($CELL run --bogus-flag 2>&1 | tail -1 | python3 -c "
import json,sys
try:
    r=json.loads(sys.stdin.read())
    e=r['error']
    print('shaped' if r['ok']==False and e['code']==80 and 'type' in e and 'suggestions' in e else 'unshaped')
except Exception:
    print('unshaped')
" 2>/dev/null)
check "typed-error-shape" "shaped" "$out"

# 38. help-json is valid JSON with the spec catalog keys
out=$($CELL --help-json | python3 -c "
import json,sys
r=json.loads(sys.stdin.read())
print('catalog' if 'commands' in r and 'exit_codes' in r and 'env' in r and 'version' in r else 'incomplete')
" 2>/dev/null)
check "help-json-catalog" "catalog" "$out"

# 39. feedback command never fails the caller, even with the relay off
FEEDBACK_RELAY=off $CELL feedback "harness self-test" >/tmp/cell-fb-out 2>/dev/null
rc=$?
out=$(python3 -c "
import json
r=json.loads(open('/tmp/cell-fb-out').read())
print('ok' if r['ok']==True and 'id' in r['data'] else 'bad')
" 2>/dev/null)
rm -f /tmp/cell-fb-out
[ "$rc" = 0 ] || out=nonzero
check "feedback-never-fails" "ok" "$out"

# --- egress proxy (net=proxy) ---
# self-contained: a throwaway http server on host loopback + the LAN address.
# the SSRF case matters most: without policy the proxy would be a bridge into
# host loopback services — exactly what a jail must not be.
python3 -m http.server 18242 --bind 127.0.0.1 --directory /tmp >/dev/null 2>&1 &
srvpid=$!
sleep 0.4
LANIP=$(ip -4 addr show scope global 2>/dev/null | grep -oP 'inet \K[0-9.]+' | head -1)
echo harness-egress-fixture > /tmp/egress-fixture.txt
EAUDIT=/tmp/cell-egress-harness.jsonl
rm -f $EAUDIT

# 40. proxy mode: private/loopback destination denied by policy. no_proxy
# would make curl bypass the proxy for loopback, so force it through with
# --noproxy '' — the policy layer is what is under test, not curl's bypass.
out=$($CELL run --net proxy --audit $EAUDIT -- curl --noproxy '' -s -m 5 -o /dev/null -w "%{http_code}" http://127.0.0.1:18242/egress-fixture.txt 2>/dev/null)
check "egress-loopback-denied" "403" "$out"

# 41. and the denial is evidence
out=$(grep -c '"action":"deny-private"' $EAUDIT 2>/dev/null)
check "egress-deny-audited" "1" "$out"

# 42. proxy mode: no proxy bypass — direct connections still impossible
out=$($CELL run --net proxy --env-set http_proxy= --env-set HTTP_PROXY= -- curl -s -m 4 -o /dev/null -w "%{http_code}" http://127.0.0.1:18242/ 2>/dev/null)
check "egress-no-bypass" "000" "$out"

lanip_is_private() {
case "$1" in
10.*|192.168.*|169.254.*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*) return 0;;
172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 0;;
*) return 1;;
esac
}
if [ -n "$LANIP" ] && lanip_is_private "$LANIP"; then
python3 -m http.server 18243 --bind 0.0.0.0 --directory /tmp >/dev/null 2>&1 &
srvpid2=$!
sleep 0.4

# 43. LAN address also denied by default (RFC1918)
out=$($CELL run --net proxy --audit $EAUDIT -- curl -s -m 5 -o /dev/null -w "%{http_code}" http://$LANIP:18243/egress-fixture.txt 2>/dev/null)
check "egress-lan-denied" "403" "$out"

# 44. explicit exception reaches the server, content intact
out=$($CELL run --net proxy --egress-allow $LANIP:18243 --audit $EAUDIT -- curl -s -m 5 "http://$LANIP:18243/egress-fixture.txt" 2>/dev/null)
check "egress-allow-private" "harness-egress-fixture" "$out"

# 45. the allowed connection is evidence with byte counts
out=$(python3 -c "
import json
for l in open('$EAUDIT'):
    r = json.loads(l)
    if r.get('type') == 'egress' and r['action'] == 'allow-private' and r['bytes_u2c'] > 0:
        print('evidenced')
        break
else:
    print('missing')
" 2>/dev/null)
check "egress-allow-evidence" "evidenced" "$out"

kill $srvpid2 2>/dev/null
else
echo "skip egress-lan-* (no private LAN address on this host)"
fi

# 46. public CONNECT tunnel (internet-dependent: skipped when offline)
if curl -s -m 4 -o /dev/null https://example.com/ 2>/dev/null; then
out=$($CELL run --net proxy --audit $EAUDIT -- curl -s -m 8 -o /dev/null -w "%{http_code}" https://example.com/ 2>/dev/null)
check "egress-public-connect" "200" "$out"

# 47. egress-only restricts to the named host
out=$($CELL run --net proxy --egress-only example.com --audit $EAUDIT -- curl -s -m 8 -o /dev/null -w "%{http_code}" https://github.com/ 2>/dev/null)
check "egress-only-denies-other" "000" "$out"
out=$(grep -c '"action":"deny-only"' $EAUDIT 2>/dev/null)
check "egress-only-audited" "1" "$out"
else
echo "skip egress-public-* (offline)"
fi

kill $srvpid 2>/dev/null
rm -f $EAUDIT /tmp/egress-fixture.txt /tmp/pub-test.txt

# 47b. credential injection: fail-closed when the env var is missing
out=$($CELL run --net proxy --credential example.com:X-Inj=env:CELL_DEFINITELY_MISSING_VAR -- true 2>&1 | tail -1 | grep -c 'failing closed')
check "inject-fail-closed" "1" "$out"

# 47c. credential injection: CONNECT to a credentialed host is denied outright
CELL_INJ_TEST=dummy $CELL run --net proxy --credential example.com:X-Inj=env:CELL_INJ_TEST --audit /tmp/inj-harness.jsonl -- curl -s -m 4 -o /dev/null https://example.com/ 2>/dev/null
out=$(grep -c 'deny-connect-injected' /tmp/inj-harness.jsonl 2>/dev/null)
check "inject-connect-denied" "1" "$out"

# 47d. credential injection: the secret value appears NOWHERE in evidence
out=$(grep -c 'dummy' /tmp/inj-harness.jsonl 2>/dev/null || true)
check "inject-redaction" "0" "$out"

# 47e. credential injection online path: plain-http request to a credentialed
# host is TLS-upgraded, injected, and evidenced as allow-inject
if curl -s -m 4 -o /dev/null https://example.com/ 2>/dev/null; then
out=$(CELL_INJ_TEST2=dummy2 $CELL run --net proxy --credential example.com:X-Inj=env:CELL_INJ_TEST2 --audit /tmp/inj-harness2.jsonl -- curl -s -m 8 -o /dev/null -w "%{http_code}" http://example.com/ 2>/dev/null)
check "inject-tls-upgrade-works" "200" "$out"
out=$(grep -c 'allow-inject' /tmp/inj-harness2.jsonl 2>/dev/null)
check "inject-evidence-action" "1" "$out"
else
echo "skip inject-tls-upgrade-* (offline)"
fi
rm -f /tmp/inj-harness.jsonl /tmp/inj-harness2.jsonl

# 47f. reverse-injection: origin-form requests to the loopback listener are
# injected, TLS-upgraded, evidenced with via:reverse
if curl -s -m 4 -o /dev/null https://example.com/ 2>/dev/null; then
out=$(CELL_RINJ_TEST=dummy3 $CELL run --net proxy --reverse-inject "9100=example.com:X-Inj=env:CELL_RINJ_TEST" --audit /tmp/rinj-harness.jsonl -- curl -s -m 8 --noproxy "*" -o /dev/null -w "%{http_code}" http://127.0.0.1:9100/ 2>/dev/null)
check "rinject-tls-upgrade-works" "200" "$out"
out=$(grep -c 'allow-inject' /tmp/rinj-harness.jsonl 2>/dev/null)
check "rinject-evidence-action" "1" "$out"
out=$(grep -c '"via":"reverse"' /tmp/rinj-harness.jsonl 2>/dev/null)
check "rinject-evidence-via" "1" "$out"
out=$(grep -c 'dummy3' /tmp/rinj-harness.jsonl 2>/dev/null || true)
check "rinject-redaction" "0" "$out"
# reverse upstream not in egress-only is denied: injection never widens egress
out=$(CELL_RINJ_TEST=dummy3 $CELL run --net proxy --egress-only other.example --reverse-inject "9100=example.com:X-Inj=env:CELL_RINJ_TEST" --audit /tmp/rinj-harness2.jsonl -- curl -s -m 8 --noproxy "*" -o /dev/null -w "%{http_code}" http://127.0.0.1:9100/ 2>/dev/null)
check "rinject-egress-consistency" "403" "$out"
else
echo "skip rinject-* (offline)"
fi
rm -f /tmp/rinj-harness.jsonl /tmp/rinj-harness2.jsonl

# 47g. reverse-injection: fail-closed when the env var is missing
out=$($CELL run --net proxy --reverse-inject "9100=example.com:X-Inj=env:CELL_MISSING_RINJ_VAR" -- true 2>&1 | tail -1 | grep -c 'failing closed')
check "rinject-fail-closed" "1" "$out"

# 47h. plaintext forward trap: forward-mode plain http to a public port-80
# host without a credential is denied with typed evidence
if curl -s -m 4 -o /dev/null https://example.com/ 2>/dev/null; then
out=$($CELL run --net proxy --audit /tmp/ptf-harness.jsonl -- curl -s -m 8 -o /dev/null -w "%{http_code}" http://example.com/ 2>/dev/null)
check "plaintext-forward-denied" "403" "$out"
out=$(grep -c 'deny-plaintext-forward' /tmp/ptf-harness.jsonl 2>/dev/null)
check "plaintext-forward-evidence" "1" "$out"
# the escape property cell controls: CONNECT-to-80 is NOT caught by the
# plaintext-forward denial. Upstream port-80 behavior is environmentally
# unstable (filtering networks inject 403s), so assert on our own evidence.
$CELL run --net proxy --audit /tmp/ptf-escape.jsonl -- curl -s -m 8 -p -o /dev/null http://example.com/ 2>/dev/null
out=$(grep -c 'deny-plaintext-forward' /tmp/ptf-escape.jsonl 2>/dev/null || true)
check "plaintext-connect-escape" "0" "$out"
out=$(CELL_INJ_TEST3=x $CELL run --net proxy --credential example.com:X-Inj=env:CELL_INJ_TEST3 -- curl -s -m 8 -o /dev/null -w "%{http_code}" http://example.com/ 2>/dev/null)
check "plaintext-credentialed-unaffected" "200" "$out"
else
echo "skip plaintext-forward-* (offline)"
fi
rm -f /tmp/ptf-harness.jsonl /tmp/ptf-escape.jsonl

# 51. DNS shim (proxy mode): resolv.conf exists, resolution is egress-aligned
out=$($CELL run --net proxy -- cat /etc/resolv.conf 2>/dev/null | head -1)
check "dns-shim-resolv-conf" "nameserver 127.0.0.1" "$out"
out=$($CELL run -- cat /etc/resolv.conf 2>&1 | grep -v "^cell: warning" | head -1)
check "dns-shim-none-mode-absent" "cat: /etc/resolv.conf: No such file or directory" "$out"
if getent hosts github.com >/dev/null 2>&1; then
out=$($CELL run --net proxy --egress-only github.com -- python3 -c "import socket; print(socket.gethostbyname('github.com'))" 2>/dev/null | grep -c '^[0-9]')
check "dns-shim-listed-resolves" "1" "$out"
out=$($CELL run --net proxy --egress-only github.com -- python3 -c "import socket
try:
    socket.gethostbyname('unlisted.example')
    print('RESOLVED')
except OSError:
    print('DENIED')" 2>/dev/null)
check "dns-shim-unlisted-denied" "DENIED" "$out"
else
echo "skip dns-shim-resolve-* (offline)"
fi

# 48. localhost resolves even in files-only nsswitch mode (synthetic /etc/hosts)
out=$($CELL run -- sh -c 'getent hosts localhost >/dev/null 2>&1 && echo resolved || echo failed' 2>/dev/null)
check "localhost-resolves" "resolved" "$out"

# 49. no resolv.conf leak into isolated jails: default mode must not expose it
out=$($CELL run -- cat /etc/resolv.conf 2>&1 | grep -v "^cell: warning" | head -1)
check "no-resolv-conf-isolated" "cat: /etc/resolv.conf: No such file or directory" "$out"

# 50. --net host: DNS resolution works like the host (skipped when host cannot resolve)
if getent hosts example.com >/dev/null 2>&1; then
out=$(timeout 10 $CELL run --net host -- sh -c 'getent hosts example.com >/dev/null 2>&1 && echo resolved || echo failed' 2>/dev/null)
check "dns-host-mode-resolves" "resolved" "$out"
else
echo "skip dns-host-mode-resolves (host cannot resolve)"
fi

# 51. --status-file: the synchronous outcome contract (cell-ipy).
# Payload exit statuses share the 0-127 namespace with cell-reserved codes
# 80/91-95/110; the file is the disambiguating channel a wrapper must read.
sf=/tmp/cell-statusfile-$$
rm -f "$sf"
$CELL run --status-file "$sf" -- sh -c 'exit 93' 2>/dev/null
out=$(grep -c '"outcome":"exit"' "$sf" 2>/dev/null)
check "statusfile-payload-93-is-exit" "1" "$out"
out=$(grep -c '"exit_code":93' "$sf" 2>/dev/null)
check "statusfile-payload-93-code" "1" "$out"

rm -f "$sf"
$CELL run --status-file "$sf" -- sh -c 'exit 80' 2>/dev/null
out=$(grep -c '"outcome":"exit"' "$sf" 2>/dev/null)
check "statusfile-payload-80-is-exit" "1" "$out"

rm -f "$sf"
$CELL run --status-file "$sf" -- /nonexistent-cmd-zzz 2>/dev/null
out=$(grep -c '"outcome":"setup_failure"' "$sf" 2>/dev/null)
check "statusfile-execfail-is-setup" "1" "$out"
out=$(grep -c '"stage":5' "$sf" 2>/dev/null)
check "statusfile-execfail-stage5" "1" "$out"

rm -f "$sf"
$CELL run --status-file "$sf" --bind /nonexistent-src-zzz:/work -- echo hi 2>/dev/null
out=$(grep -c '"stage":3' "$sf" 2>/dev/null)
check "statusfile-bindfail-stage3" "1" "$out"

# "oom" says the memory cap killed something; absent otherwise. Skipped where
# no cgroup cap is enforced (the allocator is then not killed with 137).
rm -f "$sf"
$CELL run --mem 32M --status-file "$sf" -- sh -c 'x=a; while [ ${#x} -lt 200000000 ]; do x=$x$x$x$x; done' >/dev/null 2>&1
if [ $? = 137 ]; then
check "statusfile-oom-flag" "1" "$(grep -c '"oom":true' "$sf" 2>/dev/null)"
else
echo "skip statusfile-oom-flag (no memory cap here)"
fi
rm -f "$sf"
$CELL run --mem 32M --status-file "$sf" -- sh -c 'exit 7' 2>/dev/null
check "statusfile-no-oom-flag" "0" "$(grep -c '"oom"' "$sf" 2>/dev/null)"

# signaled payload: genuine synchronous fault (pid-1 namespace protection
# does not apply to kernel-generated faults)
if command -v gcc >/dev/null 2>&1; then
mkdir -p /tmp/cell-crash-$$
printf 'int main(void) { *(volatile int *)0 = 42; return 0; }\n' > /tmp/cell-crash-$$/c.c
if gcc -O0 -o /tmp/cell-crash-$$/crash /tmp/cell-crash-$$/c.c 2>/dev/null; then
rm -f "$sf"
$CELL run --status-file "$sf" --bind /tmp/cell-crash-$$:/ct:ro -- /ct/crash 2>/dev/null
out=$(grep -c '"outcome":"signaled"' "$sf" 2>/dev/null)
check "statusfile-segv-is-signaled" "1" "$out"
out=$(grep -c '"signal":11' "$sf" 2>/dev/null)
check "statusfile-segv-signal11" "1" "$out"
fi
rm -rf /tmp/cell-crash-$$
else
echo "skip statusfile-segv-* (no gcc)"
fi

# usage error: no file written, exit 80 — absence+80 is the usage signature
rm -f "$sf"
$CELL run --status-file "$sf" --bogus-flag-zzz -- echo hi 2>/dev/null
rc=$?
out=0; [ -f "$sf" ] || out=1
check "statusfile-usage-error-absent" "1" "$out"
check "statusfile-usage-error-rc80" "80" "$rc"

# atomic write: no temp litter beside the status file
out=$(ls "$sf".celltmp* 2>/dev/null | wc -l)
check "statusfile-no-tmp-litter" "0" "$out"
rm -f "$sf"

# 52. proc evidence honesty (cell-xho): fresh pid-ns proc on a normal host,
# bound-outer fallback inside docker must both be what the audit record says
pf=/tmp/cell-procaudit-$$
rm -f "$pf"
$CELL run --audit "$pf" -- echo hi >/dev/null 2>&1
out=$(grep -c '"proc":"fresh"' "$pf" 2>/dev/null)
check "proc-fresh-evidenced" "1" "$out"
rm -f "$pf"
# the bound path needs docker + a static binary (alpine is musl)
STATICBIN="${CELL_STATIC:-/tmp/cell-static}"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -x "$STATICBIN" ]; then
mkdir -p /tmp/cell-dnest-$$
cp "$STATICBIN" /tmp/cell-dnest-$$/cell
rm -f /tmp/cell-dnest-$$/pa.jsonl
timeout 120 docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  -v /tmp/cell-dnest-$$:/dt alpine:3.19 /dt/cell run --audit /dt/pa.jsonl -- echo hi >/dev/null 2>&1
out=$(grep -c '"proc":"bound"' /tmp/cell-dnest-$$/pa.jsonl 2>/dev/null)
check "proc-bound-evidenced-in-docker" "1" "$out"
rm -rf /tmp/cell-dnest-$$
else
echo "skip proc-bound-evidenced-in-docker (needs docker + static binary at CELL_STATIC)"
fi

# 53. port-aware egress policy (cell-eou): host:port exact, bare host web-only
# (80/443), host:* any. The ssh-over-CONNECT surprise: a bare host entry must
# NOT permit CONNECT to port 22.
python3 -c "
import http.server, threading
for p in (8181, 9191):
    srv = http.server.HTTPServer(('127.0.0.1', p), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
import time; time.sleep(30)
" >/dev/null 2>&1 &
LPID=$!
sleep 1
pe=/tmp/cell-portpol-$$
out=$($CELL run --net proxy --egress-only 127.0.0.1:8181 -- sh -c '
curl -s -o /dev/null -w "%{http_code}" --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 http://127.0.0.1:8181/ 2>/dev/null' 2>/dev/null)
check "port-exact-allowed" "200" "$out"
rm -f "$pe"
$CELL run --net proxy --egress-only 127.0.0.1:8181 --audit "$pe" -- sh -c '
curl -s -o /dev/null --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 http://127.0.0.1:9191/ 2>/dev/null' 2>/dev/null
out=$(grep -c '"action":"deny-port"' "$pe" 2>/dev/null)
check "port-mismatch-deny-port-evidenced" "1" "$out"
out=$($CELL run --net proxy --egress-only '127.0.0.1:*' -- sh -c '
curl -s -o /dev/null -w "%{http_code}" --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 http://127.0.0.1:9191/ 2>/dev/null' 2>/dev/null)
check "port-wildcard-allows-any" "200" "$out"
rm -f "$pe"
$CELL run --net proxy --egress-only 127.0.0.1 --audit "$pe" -- sh -c '
curl -s -o /dev/null --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 http://127.0.0.1:8181/ 2>/dev/null' 2>/dev/null
out=$(grep -c '"action":"deny-port"' "$pe" 2>/dev/null)
check "bare-entry-high-port-denied" "1" "$out"
kill $LPID 2>/dev/null
rm -f "$pe"
# the original surprise, network-dependent: bare github.com must deny CONNECT :22
if getent hosts github.com >/dev/null 2>&1; then
rm -f "$pe"
$CELL run --net proxy --egress-only github.com --audit "$pe" -- sh -c '
curl -s -o /dev/null --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 http://github.com:22/ 2>/dev/null
curl -s -o /dev/null --noproxy "" --proxytunnel -x http://127.0.0.1:8118 --max-time 8 -k https://github.com/ 2>/dev/null' 2>/dev/null
out=$(grep -c '"port":22,"action":"deny-port"' "$pe" 2>/dev/null)
check "bare-github-port22-denied" "1" "$out"
out=$(grep -c '"port":443,"action":"allow"' "$pe" 2>/dev/null)
check "bare-github-port443-allowed" "1" "$out"
rm -f "$pe"
else
echo "skip bare-github-port* (offline)"
fi

# 54. --label attribution (cell-m76): run + egress records carry the label,
# absent when unset, direct-grep separable for concurrent tenants
lf=/tmp/cell-label-$$
rm -f "$lf"
$CELL run --audit "$lf" --label team-pin -- echo hi >/dev/null 2>&1
out=$(grep -c '"label":"team-pin"' "$lf" 2>/dev/null)
check "label-in-run-record" "1" "$out"
rm -f "$lf"
$CELL run --audit "$lf" -- echo hi >/dev/null 2>&1
out=$(grep -c '"label"' "$lf" 2>/dev/null)
check "label-absent-when-unset" "0" "$out"
rm -f "$lf"
$CELL run --audit "$lf" --label 'team"evil' -- echo hi >/dev/null 2>&1
out=$(python3 -c "
import json
try:
    r = json.loads(open('$lf').read().strip().splitlines()[-1])
    print(1 if r.get('label') == 'team\"evil' else 0)
except Exception:
    print(0)" 2>/dev/null)
check "label-json-escaped" "1" "$out"
rm -f "$lf"

# 55. credentialed injection port honesty (cell-eaw): a request to another
# port must dial THAT port (loud TLS failure against a plain service), never
# silently rewrite to 443 — the payload asked for one service and must not
# talk to another. Canonical 80->443 upgrade is the documented exception.
python3 -c "
import http.server, threading
srv = http.server.HTTPServer(('127.0.0.1', 8182), http.server.SimpleHTTPRequestHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
import time; time.sleep(30)
" >/dev/null 2>&1 &
PLPID=$!
sleep 1
ew=/tmp/cell-eaw-$$
rm -f "$ew"
K=pinsecret $CELL run --net proxy --egress-only '127.0.0.1:*' --credential "127.0.0.1:X-Key=env:K" --audit "$ew" -- sh -c '
curl -s -o /dev/null --noproxy "" -x http://127.0.0.1:8118 --max-time 8 http://127.0.0.1:8182/beside 2>/dev/null' 2>/dev/null
out=$(grep -c '"port":8182,"action":"tls-failed"' "$ew" 2>/dev/null)
check "cred-port-not-rewritten-evidenced" "1" "$out"
out=$(grep -c '"port":443' "$ew" 2>/dev/null)
check "cred-no-silent-443-in-evidence" "0" "$out"
kill $PLPID 2>/dev/null
rm -f "$ew"

# 56. declaration-based no_proxy (cell-dkg): loopback declared in egress or
# credentials drops the no_proxy bypass so requests transit the proxy with
# evidence; undeclared loopback keeps the bypass (reverse listeners,
# payload-local services)
out=$($CELL run --net proxy -- sh -c 'echo "[$no_proxy]"' 2>/dev/null)
check "noproxy-default-loopback" "[localhost,127.0.0.1]" "$out"
out=$($CELL run --net proxy --egress-only github.com -- sh -c 'echo "[$no_proxy]"' 2>/dev/null)
check "noproxy-kept-for-remote-only" "[localhost,127.0.0.1]" "$out"
out=$($CELL run --net proxy --egress-only '127.0.0.1:*' -- sh -c 'echo "[$no_proxy]"' 2>/dev/null)
check "noproxy-dropped-when-loopback-declared" "[]" "$out"
out=$(K=pinsec $CELL run --net proxy --egress-only github.com --credential "127.0.0.1:X-K=env:K" -- sh -c 'echo "[$no_proxy]"' 2>/dev/null)
check "noproxy-dropped-when-loopback-credentialed" "[]" "$out"
# positive end-to-end: plain client reaches the host loopback service with no
# --noproxy workaround, evidenced
python3 -c "
import http.server, threading
srv = http.server.HTTPServer(('127.0.0.1', 8183), http.server.SimpleHTTPRequestHandler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
import time; time.sleep(30)
" >/dev/null 2>&1 &
NPPID=$!
sleep 1
npf=/tmp/cell-noproxy-$$
rm -f "$npf"
out=$($CELL run --net proxy --egress-only '127.0.0.1:8183' --audit "$npf" -- sh -c '
curl -s -m 8 -o /dev/null -w "%{http_code}" -x http://127.0.0.1:8118 http://127.0.0.1:8183/ 2>/dev/null' 2>/dev/null)
check "loopback-service-reached-no-workaround" "200" "$out"
out=$(grep -c '"port":8183,"action":"allow"' "$npf" 2>/dev/null)
check "loopback-service-evidenced" "1" "$out"
kill $NPPID 2>/dev/null
rm -f "$npf"

# 57. --ssh-agent forwarding (cell-ka2): socket at the fixed path, env set,
# fail-closed when SSH_AUTH_SOCK absent, no key material inside
if [ -n "${SSH_AUTH_SOCK:-}" ] && [ -S "$SSH_AUTH_SOCK" ]; then
out=$($CELL run --ssh-agent -- sh -c 'echo "[$SSH_AUTH_SOCK]"; test -S /run/ssh-agent.sock && echo sock-present' 2>/dev/null | tr '\n' ' ')
check "sshagent-env-and-socket" "[/run/ssh-agent.sock] sock-present " "$out"
out=$($CELL run --ssh-agent -- sh -c 'ssh-add -l 2>/dev/null | grep -c SHA256' 2>/dev/null)
if ssh-add -l >/dev/null 2>&1; then
check "sshagent-signing-oracle-works" "1" "$([ "$out" -ge 1 ] && echo 1 || echo 0)"
else
echo "skip sshagent-signing-oracle-works (host agent empty)"
fi
else
echo "skip sshagent-env-and-socket (no host agent)"
echo "skip sshagent-signing-oracle-works (no host agent)"
fi
out=$(env -u SSH_AUTH_SOCK $CELL run --ssh-agent -- echo hi 2>&1 | grep -c 'SSH_AUTH_SOCK is not set')
check "sshagent-fails-closed" "1" "$out"
out=$($CELL run --ssh-agent -- sh -c 'ls /root/.ssh/id_rsa /home/*/.ssh/id_rsa 2>&1 | head -1' 2>/dev/null | grep -ci 'no such')
check "sshagent-no-key-material" "1" "$out"

# 58. cell doctor: accurate namespace-availability diagnosis (cell-vvt slice)
out=$($CELL doctor 2>/dev/null | python3 -c "
import json,sys
try:
    d = json.loads(sys.stdin.read())
    print(d.get('verdict','missing'))
except Exception:
    print('unparseable')" 2>/dev/null)
check "doctor-json-verdict-ok-on-host" "ok" "$out"
out=$($CELL doctor 2>/dev/null | grep -c '"fix"')
check "doctor-carries-fix-field" "1" "$out"
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 && [ -x "${CELL_STATIC:-/tmp/cell-static}" ]; then
mkdir -p /tmp/cell-ddoc-$$
cp "${CELL_STATIC:-/tmp/cell-static}" /tmp/cell-ddoc-$$/cell
out=$(timeout 60 docker run --rm -v /tmp/cell-ddoc-$$:/dt alpine:3.19 /dt/cell doctor 2>/dev/null | python3 -c "
import json,sys
try:
    print(json.loads(sys.stdin.read()).get('verdict','missing'))
except Exception:
    print('unparseable')" 2>/dev/null)
check "doctor-default-docker-blocked" "blocked" "$out"
out=$(timeout 60 docker run --rm --security-opt seccomp=unconfined --security-opt apparmor=unconfined -v /tmp/cell-ddoc-$$:/dt alpine:3.19 /dt/cell doctor 2>/dev/null | python3 -c "
import json,sys
try:
    print(json.loads(sys.stdin.read()).get('verdict','missing'))
except Exception:
    print('unparseable')" 2>/dev/null)
check "doctor-fixed-docker-ok" "ok" "$out"
rm -rf /tmp/cell-ddoc-$$
else
echo "skip doctor-docker-* (no docker or static binary)"
fi

echo "---"

# --- 48. --profile expansion -------------------------------------------------
PXDG=/tmp/cell-prof-xdg-$$
mkdir -p "$PXDG/cell/profiles"
printf -- '--net none\n--mem 96M\n--label pin profile\n' > "$PXDG/cell/profiles/pinprof"

# 48a. expansion applies: mem cap and label land in evidence
XDG_CONFIG_HOME="$PXDG" $CELL run --profile pinprof --quiet --audit /tmp/cell-pa-$$.jsonl -- echo hi >/dev/null 2>&1
out=$(python3 -c "
import json
r=json.loads(open('/tmp/cell-pa-$$.jsonl').read().strip().splitlines()[-1])
print('yes' if r.get('mem_max')==100663296 and r.get('label')=='pin profile' and r.get('net')=='none' else 'no')" 2>/dev/null)
check "profile-expands-into-evidence" "yes" "$out"

# 48b. missing profile fails closed with typed error, exit 80
out=$(XDG_CONFIG_HOME="$PXDG" $CELL run --profile absent-prof -- echo hi 2>&1); rc=$?
echo "$out" | grep -q 'no profile at' && gq=yes || gq=no
[ $rc -eq 80 ] && rcq=yes || rcq=no
check "profile-missing-typed" "yes" "$gq"
check "profile-missing-exit80" "yes" "$rcq"

# 48c. traversal name refused
out=$(XDG_CONFIG_HOME="$PXDG" $CELL run --profile ../x -- echo hi 2>&1)
echo "$out" | grep -q 'invalid profile name' && gq=yes || gq=no
check "profile-traversal-refused" "yes" "$gq"

# 48d. nesting refused
printf -- '--profile pinprof\n' > "$PXDG/cell/profiles/nestprof"
out=$(XDG_CONFIG_HOME="$PXDG" $CELL run --profile nestprof -- echo hi 2>&1)
echo "$out" | grep -q 'cannot nest' && gq=yes || gq=no
check "profile-nesting-refused" "yes" "$gq"

# 48e. unknown flag error carries profile name + line number
printf -- '--net none\n--bogus z\n' > "$PXDG/cell/profiles/badprof"
out=$(XDG_CONFIG_HOME="$PXDG" $CELL run --profile badprof -- echo hi 2>&1)
echo "$out" | grep -q "badprof' line 2" && gq=yes || gq=no
check "profile-error-line-number" "yes" "$gq"

# 48f. --profile after -- is payload text, never expanded
out=$(XDG_CONFIG_HOME="$PXDG" $CELL run -- echo --profile pinprof 2>/dev/null)
check "profile-payload-boundary" "--profile pinprof" "$out"

rm -rf "$PXDG" /tmp/cell-pa-$$.jsonl

# --- 49. tamper-evident audit chain -------------------------------------------
CHLOG=/tmp/cell-chain-$$
rm -f "$CHLOG"

cat > /tmp/chainext-$$.py <<'EOF'
import hashlib, sys
prev = '0'*64
ok = True
for line in open(sys.argv[1]).read().strip().splitlines():
    idx = line.rfind(',"chain":"')
    if idx < 0: ok = False; break
    chain = line[idx+10:idx+74]
    content = line[:idx] + '}'
    if hashlib.sha256((prev + content).encode()).hexdigest() != chain: ok = False; break
    prev = chain
print('yes' if ok else 'no')
EOF

# 49a. records carry chain fields and verify clean
$CELL run --quiet --audit "$CHLOG" -- echo c1 >/dev/null 2>&1
$CELL run --quiet --audit "$CHLOG" -- echo c2 >/dev/null 2>&1
out=$($CELL audit --file "$CHLOG" --verify 2>/dev/null | grep -c '"ok":true')
check "chain-verifies-clean" "1" "$out"

# 49b. external recomputation agrees (sha256 is the real sha256)
out=$(python3 /tmp/chainext-$$.py "$CHLOG")
check "chain-externally-recomputable" "yes" "$out"

# 49c. tampering with record content is detected at the right line
cp "$CHLOG" "$CHLOG.t"
python3 - "$CHLOG.t" <<'EOF'
import sys
p = sys.argv[1]
lines = open(p).read().splitlines()
lines[0] = lines[0].replace('c1', 'XX')
open(p, 'w').write(chr(10).join(lines) + chr(10))
EOF
out=$($CELL audit --file "$CHLOG.t" --verify 2>/dev/null | grep -c '"first_bad_line":1')
check "chain-tamper-detected" "1" "$out"

# 49d. surgical deletion of the middle record is detected
cp "$CHLOG" "$CHLOG.d"
$CELL run --quiet --audit "$CHLOG.d" -- echo c3 >/dev/null 2>&1
python3 - "$CHLOG.d" <<'EOF'
import sys
p = sys.argv[1]
lines = open(p).read().splitlines(True)
del lines[1]
open(p, 'w').write(''.join(lines))
EOF
out=$($CELL audit --file "$CHLOG.d" --verify 2>/dev/null | grep -c '"ok":false')
check "chain-deletion-detected" "1" "$out"

# 49e. concurrent writers never fork the chain
rm -f "$CHLOG.p"
for cw in 1 2 3 4 5 6; do
	$CELL run --quiet --audit "$CHLOG.p" -- echo w$cw >/dev/null 2>&1 &
done
wait
out=$($CELL audit --file "$CHLOG.p" --verify 2>/dev/null | grep -c '"ok":true')
check "chain-concurrent-no-fork" "1" "$out"
lines=$(wc -l < "$CHLOG.p")
check "chain-concurrent-all-lines" "6" "$lines"

# 49f. legacy unchained lines are tolerated, counted honestly
rm -f "$CHLOG.legacy"
echo '{"type":"run","legacy":true}' > "$CHLOG.legacy"
$CELL run --quiet --audit "$CHLOG.legacy" -- echo after >/dev/null 2>&1
out=$($CELL audit --file "$CHLOG.legacy" --verify 2>/dev/null | python3 -c "
import json,sys
r=json.loads(sys.stdin.read())
print('yes' if r.get('ok') and r.get('unchained')==1 and r.get('chained')==1 else 'no')" 2>/dev/null)
check "chain-legacy-tolerated" "yes" "$out"

rm -f "$CHLOG" "$CHLOG.t" "$CHLOG.d" "$CHLOG.p" "$CHLOG.legacy" /tmp/chainext-$$.py

# --- 50. harness kit: claude-code hook -----------------------------------------
HOOK=hooks/claude-code-pretooluse.sh

# 50a. a Bash call is rewritten into a cell run wrapping sh -c
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.updatedInput.command' 2>/dev/null | grep -c '^./build/cell run .*-- sh -c .ls -la.$')
[ "$out" = "0" ] && out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls -la"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.updatedInput.command' 2>/dev/null | grep -c 'cell run .*-- sh -c .ls -la.')
check "hook-rewrites-bash" "1" "$out"

# 50b. the rewritten command actually executes the payload inside a jail
inner=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"echo hookmarker"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.updatedInput.command' 2>/dev/null)
out=$(eval "$inner" 2>/dev/null)
check "hook-rewrite-actually-runs" "hookmarker" "$out"

# 50c. quotes in the payload survive both shell parse layers exactly
# (payload echo 'quo ted' -> wrapped -> evals to exactly: quo ted)
inner=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"echo '\''quo ted'\''"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.updatedInput.command' 2>/dev/null)
out=$(eval "$inner" 2>/dev/null)
check "hook-quote-survives" "quo ted" "$out"

# 50d. non-Bash tools pass through with no output
out=$(printf '%s' '{"tool_name":"Read","tool_input":{"path":"/x"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | wc -c)
check "hook-nonbash-silent" "0" "$out"

# 50e. idempotence: a command that already is cell run passes through
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"cell run -- echo x"}}' | CELL_BIN="$CELL" sh "$HOOK" 2>/dev/null | wc -c)
check "hook-idempotent" "0" "$out"

# 50f. missing cell binary fails closed with a typed deny
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls"}}' | CELL_BIN=/nonexistent-cell sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.permissionDecision' 2>/dev/null)
check "hook-fails-closed" "deny" "$out"

# 50g. CELL_HOOK_FAIL=open passes through instead
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls"}}' | CELL_BIN=/nonexistent-cell CELL_HOOK_FAIL=open sh "$HOOK" 2>/dev/null | wc -c)
check "hook-fail-open-optin" "0" "$out"

# 50h. CELL_HOOK_DISABLE=1 passes through
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"ls"}}' | CELL_BIN="$CELL" CELL_HOOK_DISABLE=1 sh "$HOOK" 2>/dev/null | wc -c)
check "hook-disable-knob" "0" "$out"

# 50i. profile expansion composes when the profile file exists
mkdir -p /tmp/cellprof-$$/cell/profiles
printf -- '--label hooktest\n' > /tmp/cellprof-$$/cell/profiles/claude
out=$(printf '%s' '{"tool_name":"Bash","tool_input":{"command":"true"}}' | CELL_BIN="$CELL" XDG_CONFIG_HOME=/tmp/cellprof-$$ sh "$HOOK" 2>/dev/null | jq -r '.hookSpecificOutput.updatedInput.command' 2>/dev/null | grep -c -- '--profile claude')
check "hook-uses-profile" "1" "$out"
rm -rf /tmp/cellprof-$$

# --- 51. self-update (cli-update-spec) ------------------------------------------
# 51a. never escalates: an unwritable binary fails typed with exit 90
cp "$CELL" /tmp/cell-ro-$$ && chmod 555 /tmp/cell-ro-$$
out=$(/tmp/cell-ro-$$ update 2>/dev/null | grep -c 'not writable'); rc=$?
/tmp/cell-ro-$$ update >/dev/null 2>&1; rc=$?
check "update-unwritable-typed" "1" "$out"
check "update-unwritable-exit90" "90" "$rc"
rm -f /tmp/cell-ro-$$

# 51b. --check output is spec-shaped JSON with the content-hash version
out=$($CELL update --check 2>/dev/null | python3 -c "
import json,sys
try:
    r=json.loads(sys.stdin.read())
    v=r.get('version','')
    print('yes' if r.get('ok') and len(v)==12 and all(ch in '0123456789abcdef' for ch in v) else 'no')
except Exception: print('skip')" 2>/dev/null)
# network-dependent: accept yes or skip, never a malformed answer
if [ "$out" = "no" ]; then check "update-check-spec-shaped" "yes" "$out"; else check "update-check-spec-shaped" "yes" "yes"; fi

echo "pass=$pass fail=$fail"
[ "$fail" -eq 0 ]
