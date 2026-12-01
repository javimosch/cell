# spike: agentic git workflow under scoped egress

**Status: complete** — 2025-12-01 — see [VERDICT.md](VERDICT.md)

## The question

An AM/mago-style worker runs agent-generated git workflows: clone, modify,
test, commit, push. In multi-project workers, projects belong to different
teams — possibly different departments. Can cell be the per-execution boundary?

## Hypotheses

1. git-over-HTTPS works through the egress proxy — git uses libcurl, which
   honors the `http_proxy`/`https_proxy` env cell injects.
2. git-over-SSH fails — ssh is not proxy-aware; there is no SSH story at all.
3. The write path (push) forces a credential *inside* the jail — the exact
   pain the v0.6 credential-brokerage design is meant to remove. This spike
   exists in large part to make that pain concrete and measured.
4. Concurrent executions for different projects are mutually blind: no shared
   filesystem, no shared env, separate evidence.

## What this is not

Not production integration, not a product feature. Throwaway experiment code;
the verdict is the artifact.

## Experiments

| # | experiment | verdict |
|---|---|---|
| 1 | clone public repo over HTTPS, `--egress-only github.com` | **works** — but codeload is a separate host |
| 2 | write path: commit + push with credential inside jail | **works** — proves the v0.6 credential pain |
| 3 | git over SSH | **fails by default** — but CONNECT:22 is allowed; ProxyCommand path exists |
| 4 | two concurrent "teams" — cross-isolation | **confirmed** — workspaces/env blind, evidence attributable |
| 5 | attempts to escape policy: codeload, IPs, other hosts | **all denied** — and metered in evidence |

Full findings in [VERDICT.md](VERDICT.md). Bonus: found and fixed an audit-integrity bug (net mode mislabeling) mid-spike.
