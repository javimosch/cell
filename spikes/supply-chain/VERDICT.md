# verdict: supply-chain — npm and pip installs work under scoped egress; containment verified adversarially

2025-12-01. The public use-case page's lead example finally has evidence.

## Results

| hypothesis | verdict |
|---|---|
| npm tarballs on registry.npmjs.org — one host suffices | **TRUE** — real install of `is-odd` (2 packages) completed in 2.2s scoped to `registry.npmjs.org` alone |
| pip needs TWO hosts | **TRUE — confirmed the hard way**: `pypi.org` alone fails with repeated `403 Forbidden` retries (pip retries 5×, noisy and slow to fail); tarballs live on `files.pythonhosted.org`. Denial evidenced as `deny-only`. With both hosts repeated `--egress-only` flags, install succeeds |
| postinstall containment | **VERIFIED adversarially** — see below |
| evidence volume | moderate: ~23 egress records across a handful of installs; per-connection records mean parallel-fetch noise is real but manageable |

## The adversarial postinstall — what a malicious dependency actually faces

A crafted `evil-dep` package whose postinstall attempted the classic supply-chain
attack playbook, installed with `--unsafe-perm` (scripts run as root-in-userns):

| attempt | result |
|---|---|
| exfiltrate to non-allowlisted host | **403 from the cell proxy itself**, `deny-*` in evidence |
| read /etc/shadow | file does not exist |
| read ~/.ssh | directory does not exist (HOME is jail-virtual) |
| harvest secrets from env | **nothing** — 149 env vars are npm-internal `npm_config_*` noise; the rest is proxy plumbing only. The one `key` match was `npm_config_key`, npm's own empty setting |
| enumerate host processes | sees 8 pids — the jail's own namespace only |
| write to the workspace | **succeeds** — correct: the workspace is rw because installs must write there. Containment is about what leaves, not the install itself |
| write to host /tmp | lands in jail tmpfs; host `/tmp` verified clean |

## Adoption findings (guide/doc inputs)

1. **pip needs two `--egress-only` flags** — every pip adopter hits this in minute
   one, and the failure mode (5 retries then resolution error) doesn't mention
   files.pythonhosted.org unless you read the evidence log. Usage docs updated.
2. **npm as root-in-userns drops postinstall privileges** to `nobody` by default —
   scripts then can't write even inside their own package dir. Installs that build
   native addons need `--unsafe-perm` inside the jail. Not a cell bug — npm behavior
   — but invisible until you hit it.
3. The 403 comes **from the cell proxy**, which means denied clients see a fast,
   clean failure — except pip, which retries anyway.

## Verdict

**The supply-chain use case is real and copy-pasteable today** for both npm and
pip — with the two-host pip recipe documented. The containment story survived a
purpose-built malicious package with zero escapes.
