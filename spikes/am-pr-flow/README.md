# spike: am-pr-flow — the full autonomous PR loop, zero credentials in jail

**Status: in progress** — 2025-12-01

## The question

The AM/mago end-state: an agent clones a private repo, asks an LLM for a
change, applies it, pushes a branch, opens a PR — with every credential
injected host-side. Each piece is proven; does the assembled loop hold?

## Shape

- git clone/push: `--credential "github.com:Authorization=Basic env:GH_B64"`
- REST PR creation: `--credential "api.github.com:Authorization=Bearer env:GH_TOKEN"`
- LLM: `--credential "openrouter.ai:Authorization=Bearer env:ORKEY"`
- three credential types coexisting on one run — never tested before
