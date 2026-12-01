# verdict: am-pr-flow — the full autonomous PR loop works, zero credentials in jail

2025-12-01. The AM/mago end-state, demonstrated end-to-end and server-verified.

## What ran — inside ONE jail, ONE cell invocation

```
keys-in-jail: 0          ← zero credential material in the payload's environment
1-clone: OK              ← private repo, git smart-HTTP, Basic injection
2-read: OK
AGENT: applied LLM improvement   ← openai SDK streaming off, Bearer injection
4-push: OK               ← new branch pushed, Basic injection
5-pr: PR #1 server-verified      ← api.github.com REST, Bearer injection
```

The LLM (gpt-4o-mini via OpenRouter) was shown `code.py`, produced
`def greet(name='friend'): return f'hello, {name}'`, the agent applied it,
committed, pushed branch `agent-improvement`, and opened PR #1 — all
server-verified after the fact. The throwaway repo was deleted.

## Three credential types coexisting on one run — first time tested

```
--credential "github.com:Authorization=Basic env:GH_B64"       (git smart-HTTP)
--credential "api.github.com:Authorization=Bearer env:GH_TOKEN" (REST)
--credential "openrouter.ai:Authorization=Bearer env:ORKEY"     (LLM)
```

Evidence: 11 injected connections, honestly attributed per host —
github.com ×8 (git's chatty protocol), api.github.com ×2, openrouter.ai ×1 —
with correct byte accounting in both directions (the c2u fix from
llm-streaming holding up in production shape).

## Operational findings

1. **github.com vs api.github.com are separate credential entries** — same
   token, different header FORMAT (Basic for git, Bearer for REST). Both must
   be declared. Not obvious; belongs in the AM adoption recipe.
2. **git's protocol chattiness is visible in evidence**: 8 connections for
   clone+push (keep-alive force-close means every request family pays a fresh
   TLS handshake). Cost accepted for correctness; documented in v0.6.
3. **python version pinning matters for SDK use**: the payload must use the
   same python as the bound site-packages (`/usr/bin/python3` is 3.10 while
   the user default is 3.11 — a PATH override silently broke the import).
   Operational, not cell's bug — but AM adopters will hit it.
4. Operator error observed honestly: base64 of `:token` (empty username)
   yields a 401 indistinguishable from injection failure. When debugging,
   verify the credential construction before blaming the proxy —
   `allow-inject` in evidence plus a 401 means the header WAS injected and
   the upstream rejected it.

## Verdict

**The write-side autonomous agent story is complete.** Combined with
spike-orchestrator (multi-tenant dispatch) and spike-llm-streaming (SSE),
every piece of the AM/mago/remotefs shape is now evidence-backed. The one
remaining gap for real harnesses is the real-harness findings: native-binary
agents (fx) need the loopback reverse-injection listener and a DNS story.
