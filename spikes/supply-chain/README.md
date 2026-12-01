# spike: supply-chain — npm/pip install under scoped egress

**Status: in progress** — 2025-12-01

## The question

The public use-case page leads with `npm install` scoped to the registry —
never once run. Package installs are the nastiest realistic client: parallel
fetches, postinstall scripts executing arbitrary code, multi-host layouts.

## Hypotheses

1. npm tarballs are served from registry.npmjs.org itself — one host suffices
2. pip needs TWO hosts (pypi.org metadata + files.pythonhosted.org tarballs)
   — the docs example doesn't say this
3. postinstall scripts run inside the jail and are contained (no network
   beyond the allowlist, no host fs) — the actual threat being mitigated
4. evidence volume per install is surprisingly high (parallel connections)

## Method

Real npm install of a small package with a postinstall script inside cell.
Adversarial postinstall: attempt network beyond allowlist, read /etc/shadow,
write outside workspace — all should fail with evidence.
