#!/bin/sh
# the zero-key demo: an agent authenticates to GitHub, reads a private
# protocol exchange, and the credential never exists inside the jail.
# every claim in the output is a real command running right now.
set -e
C=${CELL:-cell}
DEMO=/tmp/cell-demo-$$
mkdir -p "$DEMO"
export GH_TOKEN=${GH_TOKEN:-$(gh auth token 2>/dev/null)}
[ -n "$GH_TOKEN" ] | gh auth token >/dev/null 2>export GH_TOKEN=${GH_TOKEN:?needs GH_TOKEN in the operator env - the point is the jail never gets it}1 | { echo "needs GH_TOKEN or an authed gh cli — the point is the jail never gets it"; exit 1; }

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

say "1. the operator holds the token. the jail policy injects it for exactly one host."
printf '   policy: --net proxy --egress-only api.github.com:443 --credential api.github.com:Authorization="Bearer env:GH_TOKEN"\n'

say "2. inside the jail: is the token in the environment?"
$C run --quiet --net proxy --egress-only api.github.com:443 \
	--credential "api.github.com:Authorization=Bearer env:GH_TOKEN" \
	--audit "$DEMO/evidence.jsonl" \
	-- sh -c 'echo "   GH_TOKEN in jail env: [${GH_TOKEN:-<absent>}]" ; ls /run/secrets 2>&1 | head -1'

say "3. the same jailed command authenticates to the GitHub API:"
$C run --quiet --net proxy --egress-only api.github.com:443 \
	--credential "api.github.com:Authorization=Bearer env:GH_TOKEN" \
	--audit "$DEMO/evidence.jsonl" \
	-- curl -s https://api.github.com/user | python3 -c '
import json,sys
u = json.loads(sys.stdin.read())
print("   authenticated as:", u.get("login"), "— the API saw the token, the payload never did")'

say "4. anything beyond the one declared host fails closed:"
$C run --quiet --net proxy --egress-only api.github.com:443 \
	--credential "api.github.com:Authorization=Bearer env:GH_TOKEN" \
	--audit "$DEMO/evidence.jsonl" \
	-- sh -c 'curl -s --max-time 5 https://evil.example.com >/dev/null 2>&1; echo "   curl to evil.example.com exit: $?"' || true

say "5. the evidence is a hash-chained receipt, verifiable by anyone:"
$C audit --file "$DEMO/evidence.jsonl" --verify | python3 -c '
import json,sys
r = json.loads(sys.stdin.read())
print("   chain verification:", "OK" if r.get("ok") else "BROKEN", "-", r.get("lines"), "lines,", r.get("chained"), "chained")
print("   head:", r.get("head","")[:32], "…  <- anchor this off-host and history becomes tamper-proof")'

say "6. the receipts, raw:"
grep -o '"type":"[a-z-]*"' "$DEMO/evidence.jsonl" | sort | uniq -c | sed 's/^/   /'
echo "   full log: $DEMO/evidence.jsonl"
printf '\n\033[1mthe agent did real authenticated work. the token was never in its environment.\033[0m\n'
