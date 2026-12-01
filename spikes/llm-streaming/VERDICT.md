# verdict: LLM streaming through credential injection — WORKS

2025-12-01. The use case v0.6 was built for survives contact with reality.

## Method

OpenRouter (OpenAI-compatible API, real provider, real SSE) with
`openai/gpt-4o-mini`. Payload inside the jail carries only a dummy key and
speaks plain HTTP to the loopback proxy; `--credential
"openrouter.ai:Authorization=Bearer env:ORKEY"` injects host-side.

## Results

| test | result | evidence |
|---|---|---|
| non-streaming completion | PASS | full response, zero key in jail env |
| SSE streaming, long generation | PASS — incremental | 403 chunks spread over 6.09s in-jail vs 6.38s direct baseline. Buffered delivery would show a sub-second burst at the end; observed chunk timing matches the server-side generation pace |
| python `openai` SDK, `http://` base_url, dummy key | PASS | SDK accepts plain-http base URL without complaint; streams chunks; first-chunk 1.57s, total 2.24s |
| control: same SDK call without `--credential` | FAILS as designed | 404 — see finding 2 |
| 4 concurrent streaming completions | PASS | all four complete in ~1.2s each |
| evidence honesty | PASS with one bug | `action:"allow-inject"`, `injected_header` recorded, byte/duration accounting on downstream — but see finding 1 |

## Findings

### 1. EVIDENCE BUG — FIXED in spike: `bytes_c2u: 0` on injected connections

Injected egress records show zero client-to-upstream bytes — the request head
is consumed by the injector and re-serialized, and the c2u counter never gets
wired. Downstream accounting is correct (128421 bytes recorded for the 7s
stream). For an operator, "what did the agent send the LLM" is exactly the
c2u direction — prompt sizes matter for cost auditing. **Fixed mid-spike:**
the second pump message overwrote `c2u` instead of accumulating, zeroing the
pre-counted request-head bytes whenever the c2u pump reported second —
race-dependent, same failure family as `audit-net-truthful`. Post-fix:
`bytes_c2u: 393` on a non-streaming completion. Harness 57/57.

### 2. ADOPTION TRAP: no-injection plain HTTP fails with a confusing 404

Without `--credential`, a payload speaking plain HTTP to openrouter.ai is
forwarded as plain HTTP to port 80, where the CDN edge answers 404 Not Found
— indistinguishable from a wrong URL. Adopters who forget the flag or
misspell the host will debug the wrong thing. Options: deny plain-HTTP
forward to port 80 by default with a typed error (`deny-plaintext-upgrade`),
or document loudly. Belongs in the guide either way.

### 3. Streaming works because of the v0.6 lifecycle decisions, not despite them

The forced `Connection: close` on injected connections — introduced to fix
git pipelining — is harmless for SSE: streaming responses are single
long-lived responses, no pipelining needed. The shutdown-then-collect
teardown doesn't truncate streams: the pump lives until upstream closes,
which is exactly how SSE ends. No changes needed.

### 4. x-api-key header style untested

Anthropic's API uses `x-api-key` rather than `Authorization`. Same injection
code path, different header name — mechanically equivalent, but no Anthropic
key was available on this machine to verify end-to-end. Low risk; flagged,
not verified.

### 5. SDK base-url cooperation varies — python openai is clean

Hypothesis 3 (SDKs refuse http:// base URLs) is FALSE for python-openai
2.20. No warning, no validation error. Other SDKs unverified.

## Verdict

**The LLM credential-brokerage story is real.** An agent harness can be
jailed with zero LLM keys in its environment and still stream completions —
the exact shape remotefs/AM/mago need. The one fix-worthy bug is evidence
upstream-byte accounting; the one adoption trap is the confusing no-injection
404.
