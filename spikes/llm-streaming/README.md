# spike: LLM streaming through credential injection

**Status: in progress** — 2025-12-01

## The question

v0.6 credential brokerage is verified only against GitHub's request-response
API. The use case it was built for — agents calling LLM APIs — has the worst
connection shape: SSE streaming responses, long-lived, unidirectional. Does
the injection path survive it?

## Hypotheses

1. Non-streaming completion works (same shape as github API — expect pass)
2. SSE streaming is where it breaks: long-lived unidirectional responses vs
   the pump/teardown semantics — the riskiest surface
3. SDKs may refuse http:// base URLs (client-side validation)
4. x-api-key style headers inject as cleanly as Authorization

## Method

OpenRouter (OpenAI-compatible) as the test API — real provider, real SSE.
Cheapest model, minimal tokens. curl for protocol truth, SDK if available.
