# verdict: agentic git workflow under scoped egress

**2025-12-01 — spike complete. Bottom line: the read path and the multi-team
isolation story work today; the write path works but proves the v0.6
credential-brokerage pain is real and specific.**

## What was tested

A simulated AM/mago-style worker executing agentic git workflows inside cell:
clone, modify, commit, push — plus the multi-team separation question: one
worker, concurrent projects owned by different teams.

## Results by hypothesis

### 1. git-over-HTTPS through the proxy — CONFIRMED

`git clone https://github.com/...` works out of the box with
`--net proxy --egress-only github.com`. git uses libcurl, which honors the
`*_proxy` env cell injects. Smart-HTTP stays on `github.com` for the whole
clone; no extra hosts needed.

**Gotcha found:** `codeload.github.com` is a *different host* — release
tarballs and archive downloads are denied under `--egress-only github.com`.
Real workflows need `--egress-only github.com --egress-only codeload.github.com`
(and probably `api.github.com` for `gh`). This is the kind of thing adopters
will trip on in minute one; it belongs in the docs.

### 2. git-over-SSH — nuanced: dead by default, mechanically possible

- Default `git@github.com:` fails in proxy mode: ssh is not proxy-aware.
- **But** ssh *can* traverse the CONNECT proxy with
  `ProxyCommand="nc -X connect -x 127.0.0.1:8118 %h %p"` — verified: the audit
  shows `port:22, action:allow`, handshake bytes flowed. Keys still have to be
  inside the jail, which fails for a different reason (env scrubbed, `~/.ssh`
  invisible — correct behavior).
- **Design surface discovered:** CONNECT policy is host-granular, *any port*.
  `--egress-only github.com` permits CONNECT to `github.com:22` (ssh),
  `:443` (https), or any other port. That is broader than the docs' "HTTPS
  tunneling" framing. Whether port-aware policy (`--egress-only
  github.com:443`) should exist is a real v0.6-adjacent design question.

### 3. The credential problem — CONFIRMED, and sharper than expected

Push requires a credential *inside* the jail (passed `--env-set GH_TOKEN`).
The measured problem is not exfiltration to a third host — scoped egress
handles that. **The problem is that the credential is omnipotent on the one
host you must allow.** Demonstrated live: a token injected for pushing to
`cell-spike-throwaway` successfully read `javimosch/machin` and
`javimosch/remotecmd-cli` — lateral access across every repo the user owns,
without ever leaving the allowed egress set. Had `api.github.com` been
allowed (real workflows need it), the same token could delete repos, rotate
keys, add collaborators.

This is the exact shape of the v0.6 credential-brokerage case: the secret
must not be in the jail at all. The parent should inject it host-side into
the git/HTTP exchange — the jail sees only the operation, never the token.
The spike turns that from a design intuition into a measured requirement.

### 4. Multi-team concurrent isolation — CONFIRMED

Two concurrent executions (team-alpha, team-beta), each bound only to its own
project workspace:

- each sees only its own files; the other team's path *does not exist* inside
  the jail (not permission-denied — absent)
- env scrubbing works per-run: each run carried only its own `TEAM_KEY`
- both wrote outputs concurrently without interference
- audit attribution is possible via `binds` + pid, but there is **no explicit
  tenant label** — correlating runs to teams means parsing workspace paths.
  A `--label` flag recorded into the audit record is the natural small feature
  for multi-tenant operators.

### 5. Escape attempts — all denied

- other hosts (gitlab.com): 403 from proxy, surfaced to git as a clean error
- `codeload.github.com` under `github.com`-only policy: denied
- raw-IP bypass (`https://140.82.121.4`): denied — `deny-only` in evidence
- denials are metered in the audit with zero bytes — the evidence distinguishes
  "tried and failed" from "never tried"

## Bug found and fixed during the spike

**Audit mislabeled net mode**: run records wrote `net:"host"` for `--net
proxy` runs (enum-through-boolean). For a multi-tenant operator this is the
worst possible lie — it makes mediated executions look like unaudited host
networking. Fixed in 82d2957 (or adjacent commit), pinned by new harness
check `audit-net-truthful`, 52/52.

## What this means for adoption

- **mago/AM read-side and isolation: usable today.** Per-project execution
  with scoped egress, honest evidence, workspace isolation — no blockers.
- **The blocker for autonomous write-side agents is exactly v0.6**: credential
  brokerage. Not a nice-to-have — the spike shows scoped egress does not
  contain an in-jail credential *at all* for the service the credential
  belongs to.
- **Docs gaps to close:** codeload/api.github.com host list for real GitHub
  workflows; the any-port nuance of CONNECT policy; SSH-via-ProxyCommand as
  either documented possibility or deliberate denial.

## Raw evidence

All runs recorded in `~/.local/state/cell/audit.jsonl` on 2025-12-01 between
12:01–12:07 UTC (laptop). Throwaway repo `cell-spike-throwaway` created and
deleted same day; the push that landed in it was force-verified then destroyed
with the repo.
