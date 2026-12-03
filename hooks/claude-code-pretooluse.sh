#!/bin/sh
# cell harness kit - Claude Code PreToolUse hook.
# Rewrites every Bash tool call so it executes inside a cell jail:
#   cell run [policy] -- sh -c '<original command>'
# Install: see docs/harness.md. Requires jq and cell on PATH.
#
# Env knobs:
#   CELL_BIN           path to the cell binary (default: cell)
#   CELL_HOOK_DISABLE  1 = pass every command through untouched
#   CELL_HOOK_FAIL     closed (default): deny Bash when cell is unusable
#                      open: let commands run unjailed when cell is unusable
#   CELL_PROFILE       profile name to expand (default: claude, falling back
#                      to builtin flags when the profile file does not exist)

input=$(cat)

# only rewrite Bash calls; everything else passes through silently
tool=$(printf '%s' "$input" | jq -r '.tool_name // empty' 2>/dev/null)
[ "$tool" = "Bash" ] || exit 0

[ "${CELL_HOOK_DISABLE:-0}" = "1" ] && exit 0

cellbin=${CELL_BIN:-cell}
if ! command -v "$cellbin" >/dev/null 2>&1; then
	[ "${CELL_HOOK_FAIL:-closed}" = "open" ] && exit 0
	printf '%s\n' '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"cell hook: cell binary not found (set CELL_HOOK_FAIL=open to run unjailed, or install cell)"}}'
	exit 0
fi

cmd=$(printf '%s' "$input" | jq -r '.tool_input.command // empty' 2>/dev/null)
[ -n "$cmd" ] || exit 0

# idempotence: never wrap a command that already is a cell invocation
case "$cmd" in
	cell\ run*|"$cellbin"\ run*) exit 0 ;;
esac

# single-quote escape: ' -> '\''  (the only escaping sh -c needs)
esc=$(printf '%s' "$cmd" | sed "s/'/'\\\\''/g")

profile=${CELL_PROFILE:-claude}
profdir=${XDG_CONFIG_HOME:-$HOME/.config}/cell/profiles
if [ -f "$profdir/$profile" ]; then
	wrap="$cellbin run --profile $profile -- sh -c '$esc'"
else
	# builtin default: full filesystem isolation, proxied network with
	# complete evidence, observe-and-allow until the operator writes policy
	wrap="$cellbin run --quiet --net proxy -- sh -c '$esc'"
fi

jq -n --arg c "$wrap" \
	'{hookSpecificOutput:{hookEventName:"PreToolUse",updatedInput:{command:$c}}}'
