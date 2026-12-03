---
title: harness integration
nav_order: 7
---

# Harness integration — agents don't choose their sandbox, harnesses do

cell's adoption surface is not the agent. It is the harness that spawns the
agent. This kit makes cell the sandbox your harness already has, with one
hook script and zero changes to the agent.

## Claude Code

Claude Code fires **PreToolUse hooks** before every tool call and lets the
hook rewrite the tool input. `hooks/claude-code-pretooluse.sh` rewrites every
Bash call into:

```
cell run [policy] -- sh -c '<the original command>'
```

### Install

```sh
# 1. the hook needs cell and jq on PATH
command -v cell jq

# 2. register the hook in ~/.claude/settings.json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "/path/to/cell/hooks/claude-code-pretooluse.sh" }
        ]
      }
    ]
  }
}

# 3. allowlist the wrapper once — every rewritten command starts with it,
#    so a single permission rule covers everything the harness ever runs:
#    permissions -> allow -> Bash(cell run:*)
```

From then on, every shell command the agent runs is jailed: filesystem
writes confined to the workspace, network proxied with full evidence,
secrets injectable without the payload ever seeing them. Verify the evidence
stream afterwards:

```sh
cell audit --verify
```

### What the default policy is

Without a profile, the hook uses `--net proxy` with no egress rules:
**observe-and-allow** — all network goes through the proxy and into the
evidence record, nothing is denied yet. Filesystem isolation is always on.
Tightening egress is the operator's knob, not the agent's:

```sh
cp examples/profiles/claude ~/.config/cell/profiles/claude
# edit: the example opens web-only egress (*:443, *:80), everything else
# fails closed. Pin exact hosts with --egress-only api.github.com:443 etc.
```

With the profile present the hook expands `--profile claude` — the evidence
record carries every flag, so the policy itself is auditable.

### Knobs

| env | effect |
|---|---|
| `CELL_BIN` | path to the cell binary (default `cell`) |
| `CELL_PROFILE` | profile name to expand (default `claude`) |
| `CELL_HOOK_DISABLE=1` | pass everything through untouched |
| `CELL_HOOK_FAIL=open` | run unjailed when cell is missing (default: **deny**) |

The fail-closed default is deliberate: a safety hook that silently stops
safety-ing when its binary goes missing is worse than no hook. The deny
message tells the agent exactly what happened, so it can surface it to you
instead of retrying forever.

### Properties the hook guarantees

- **Idempotent** — a command already starting with `cell run` passes through
  untouched, so manual jail usage never nests.
- **Quote-safe** — payload commands go through exactly one escaping layer
  (single-quote doubling), pinned in the harness with `echo it's`.
- **Fail-closed** — missing cell denies the call with a typed reason unless
  you opt into `CELL_HOOK_FAIL=open`.
- **Silent for non-Bash** — Read/Write/Edit and every other tool pass through
  with zero hook output.

## Other harnesses

The integration shape is the same everywhere: intercept the shell-exec seam,
wrap, evidence. Any harness with a pre-exec hook or a configurable shell
wrapper can adopt cell the same way — the hook script is 60 lines of POSIX
sh with one jq dependency, read it and port it. If your harness has no hook
mechanism at all, the honest fallback is wrapping the harness itself:

```sh
cell run --profile harness -- claude     # the whole session in one jail
```

Coarser (everything shares one policy), but zero integration work, and the
evidence chain still records everything.
