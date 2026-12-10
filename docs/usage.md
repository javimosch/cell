---
layout: default
title: Usage
nav_order: 2
permalink: /usage
---

# Usage reference

```
cell run [flags] -- command [args...]
cell help-json        machine-readable command catalog
cell guide            embedded operator manual (--human for prose)
cell audit            tail the evidence log
cell feedback         report bugs/ideas upstream
cell version --json   version information
```

## Network modes

| mode | meaning |
|---|---|
| `none` (default) | isolated network namespace, loopback only. No external route exists at all. |
| `proxy` | still loopback-only — but the parent accepts connections inside the netns and proxies them with policy + evidence. |
| `host` | share the host network. Opt-in, unaudited, for when you mean it. |

In `--net host` mode the payload shares the host network wholesale, so name
resolution behaves like the host's: `/etc/hosts` and `/etc/resolv.conf` are
bound read-only and nsswitch enables `dns`. In the isolated modes neither
file exists — there is no route to any nameserver anyway, so resolution
fails fast instead of hanging. A synthetic `/etc/hosts` with the standard
localhost entries exists in every mode.


## Flags

### Isolation and filesystem

| flag | default | meaning |
|---|---|---|
| `--bind HOST:INNER[:ro\|rw]` | — | bind a host path into the jail; ro unless specified. Repeatable. |
| `--workdir PATH` | `/` | working directory inside the jail |
| `--strict-writes` | off | landlock layer: writes only in scratch areas and rw binds |
| `--tmpfs-size SIZE` | `64m` | size of the fresh tmpfs the jail root is assembled on |

### Environment

| flag | meaning |
|---|---|
| `--env KEY` | pass one host environment variable through. Repeatable. Everything else is scrubbed. |
| `--env-set KEY=VAL` | set a variable explicitly |

### Resources

| flag | default | meaning |
|---|---|---|
| `--pids N` | `512` | cgroup v2 pids cap (best effort — depends on host delegation) |
| `--cpu N` | none | cpu cap in cores (`0.5`, `2` or `500m`), as `cpu.max` per 100 ms. Needs the cpu controller delegated to your user (often only `memory pids` are): without it cell warns and the audit's `cgroup` reads `partial` or `unavailable` |
| `--mem SIZE` | none | memory cap; sets swap to zero too, because `memory.max` alone reclaims into swap instead of killing |
| `--no-cgroup` | — | skip resource limits entirely |

### Egress policy (`--net proxy`)

| flag | meaning |
|---|---|
| `--egress-allow HOST` | exception for a private/loopback address that policy would otherwise deny. Repeatable. |
| `--egress-only HOST` | restrict egress to the named hosts, everything else denied. Repeatable. |

**no_proxy is declaration-based**: the jail env carries
`no_proxy=localhost,127.0.0.1` so payload-local services and the
reverse-injection listeners connect directly. But declaring loopback in
`--egress-only`/`--egress-allow`/`--credential` means "route loopback through
the proxy" — the host's loopback is only reachable that way — so the bypass
is dropped for that run. Without this, curl silently bypassed the proxy and
hit the empty jail loopback (connection refused, zero evidence). Edge case:
combining loopback-in-egress with `--reverse-inject` drops the bypass the
reverse listener relies on — cell warns at startup; such clients need an
explicit `--noproxy` override.

**Port-aware entries** (since 0.8): every HOST above is `host`, `host:port`,
or `host:*`. A bare host means **web ports only (80/443)** — before 0.8 it
meant any port, which let `CONNECT github.com:22` (ssh-over-CONNECT) through
a policy that read as web access. Write `host:22` for exact ports, `host:*`
for the old any-port semantics explicitly. A host that matches but a port
that doesn't is denied with the distinct evidence action `deny-port`
(telling "right host, wrong port" apart from "host not listed"). DNS
resolution stays port-independent: a `host:443` entry still resolves the
name, the port gate applies at connect time.
| `--proxy-port N` | loopback port the in-jail proxy listener uses (default 8118) |

The proxy resolves each destination **once**, checks policy against the
packed IPv4, then dials the literal address — there is no DNS-rebinding
window. Private, loopback, link-local and carrier-grade-NAT ranges are
denied by default, which makes the proxy useless as an SSRF bridge into
host or LAN services.

### Credential brokerage (`--credential`)

The problem: a payload that needs a GitHub token or LLM API key would normally
carry it *inside* the jail — where scoped egress cannot contain it, because
the credential is omnipotent on the one host the workflow must allow.
Brokerage moves the secret out: the payload speaks plain HTTP through the
proxy, and cell injects the credential **host-side** before upgrading to
verified TLS upstream. The secret never exists inside the jail — not in its
environment, not on its loopback, nowhere.

**Port semantics** (since 0.8.0): the payload's requested port is the upstream
port — a plain-http request to `host:8080` dials TLS to 8080, never silently
to 443. The one exception is the canonical upgrade: port 80 maps to TLS 443.
A non-TLS service fails loudly (`tls-failed` evidence at the correct port),
and the credential is only ever sent after verified TLS, so nothing leaks.
For HTTPS services on non-standard ports the payload simply uses
`http://host:8443/` — and `--egress-only host:8443` pins exactly that service.
A credentialed host is immune to the plaintext-forward denial only for the
ports egress policy permits, like everything else.

```
cell run --net proxy --egress-only api.anthropic.com \
         --credential "api.anthropic.com:x-api-key=env:ANTHROPIC_KEY" \
         -- python3 agent.py
```

The grammar is `HOST:HEADER=[PREFIX]env:VAR` (repeatable). The env var is
read once in the parent at spawn; the value never appears in argv, in the
jail, or in any audit record — evidence records the host and header *name*
only, and the harness pins the redaction. A static prefix attaches schemes:
`Bearer env:TOK`, `Basic env:B64`. If the variable is unset the run fails
closed with a usage error — it never silently proceeds credential-less.

Properties, all harness- or spike-verified:

- the payload cannot override the credential — a payload-supplied header of
  the same name is stripped before injection
- injection is bound to the policy-checked host; CONNECT to a credentialed
  host is denied outright (opaque tunneling would bypass injection)
- keep-alive is force-disabled on injected connections: each request gets a
  fresh, fully-injected connection. This costs a TLS handshake per request —
  correctness before performance
- upstream responses are plaintext inside the jail by design (they are the
  payload's own data) — but response-path credential-equivalents (session
  cookies) are a documented residual channel

**git recipe** — git smart-HTTP accepts only HTTP Basic, so encode once on
the host and inject with the `Basic ` prefix:

```
export GH_B64=$(printf 'x-access-token:%s' "$(gh auth token)" | base64 -w0)
cell run --net proxy --egress-only github.com \
         --credential "github.com:Authorization=Basic env:GH_B64" \
         --bind ~/proj:/work:rw --workdir /work -- sh -c '
  git config --global url."http://github.com/".insteadOf "https://github.com/"
  git clone https://github.com/you/repo; cd repo; git push'
```

The `insteadOf` rewrite makes git speak plain HTTP through the proxy; every
request is authenticated host-side. Verified end-to-end: clone of a private
repo, commit, push — with zero credential material inside the jail.

**LLM recipe** — point the SDK's base URL at plain HTTP on the real host;
the injected `*_proxy` env routes it through the proxy:

```
ANTHROPIC_BASE_URL=http://api.anthropic.com \
cell run --net proxy --egress-only api.anthropic.com \
         --credential "api.anthropic.com:x-api-key=env:ANTHROPIC_KEY" \
         --env-set ANTHROPIC_BASE_URL=http://api.anthropic.com -- python3 agent.py
```

### DNS inside the jail (proxy mode)

`/etc/resolv.conf` exists in proxy mode and points at a shim on
`127.0.0.1:53`: the parent resolves host-side and answers inside the jail.
This exists so clients with direct-resolution preflights fail fast and
truthfully instead of dying misleadingly on a missing resolv.conf.
**Resolution is egress-aligned**: with `--egress-only`, only listed names
resolve — an unrestricted resolver would be a covert exfiltration channel
(data hides in query names). Unlisted names get fast NXDOMAIN. AAAA returns
NODATA (the jail has no v6 route). Direct connection after resolution still
fails — there is no outbound route; resolution is a truth-telling service,
not a connectivity bypass.

## Plain-HTTP forward is denied by default

Forward-mode plain HTTP to a **public** port-80 host with no credential
entry is denied with typed evidence (`deny-plaintext-forward`). Modern
hosts answer port 80 with redirects or CDN-edge 404s indistinguishable
from a wrong URL — exactly what an operator who misspelled a `--credential`
host debugs for hours. Exemptions: credentialed hosts (injection upgrades),
private ranges (intranet http is legitimate), non-80 ports (explicit =
deliberate). The deliberate escape for genuinely plain-http public hosts:
`curl --proxytunnel` forces CONNECT, which tunnels port 80 fine.

## Reverse-injection: agents that demand https

Some clients validate base URLs — https required for remote hosts, plain
http allowed only for loopback (fx does this explicitly; the Ollama-shaped
exception). Forward-mode injection cannot serve them: they refuse to speak
plain http to a remote host. The reverse-injection listener is the answer —
the client points at loopback, which its own rules permit:

```
cell run --net proxy --egress-only openrouter.ai \
         --reverse-inject "9000=openrouter.ai:Authorization=Bearer env:ORKEY" \
         -- fx ask "..."
```

with the client configured for `base_url: http://127.0.0.1:9000/api/v1` and
no auth of its own. The listener accepts origin-form requests, rewrites the
Host header to the upstream, injects the credential host-side, and upgrades
to verified TLS. Repeatable (one port per upstream). Evidence carries
`"via":"reverse"` so operators can tell which path a credential traveled.
Injection never widens egress: the upstream must still satisfy --egress-only
when that policy is in use. Verified end-to-end with fx completing real
agentic tasks.

## Supply-chain installs

```
cell run --net proxy --egress-only registry.npmjs.org \
         --bind "$PWD:/work:rw" -- sh -c 'cd /work && npm install'
```

npm serves everything from `registry.npmjs.org` — one host suffices. Two
gotchas, both measured in spikes/supply-chain:

- **npm runs postinstall scripts as `nobody` when you are root** (and inside
  cell you are root-in-userns). Scripts that write to their own package dir —
  native builds — fail silently. Pass `--unsafe-perm` to npm inside the jail.
- pip is a **two-host** client: metadata on `pypi.org`, tarballs on
  `files.pythonhosted.org`. With only the first, pip retries five times and
  fails with a proxy error that never names the real problem:

```
cell run --net proxy --egress-only pypi.org --egress-only files.pythonhosted.org \
         --bind "$PWD:/work:rw" -- sh -c 'cd /work && pip install -r requirements.txt'
```

## Running cell inside docker

cell can execute *inside* a docker container — for orchestrators like CI
runners or multi-tenant agent services that are themselves containerized —
with two container flags:

```
docker run --security-opt seccomp=unconfined \
           --security-opt apparmor=unconfined ...
```

Both strip the container's own syscall/mount filtering, so this is sound only
when docker is the packaging layer and cell is the security boundary — the
semi-trusted workload must never run unjailed in such a container. One honest
degradation: docker masks `/proc` with locked over-mounts, so the jail cannot
mount a fresh proc tied to its own pid namespace; cell falls back to binding
the outer (still masked) `/proc` and warns. The payload then sees
container-wide process argv — not environ — which matters when concurrent
jails share the container. Rootless docker, gVisor and kubernetes restricted
profiles are unverified territory. Full analysis: `spikes/nest/VERDICT.md`.

### Evidence

| flag | default | meaning |
|---|---|---|
| `--audit PATH` | `~/.local/state/cell/audit.jsonl` | evidence log location |
| `--no-audit` | off | disable evidence for this run |
| `--label TEXT` | unset | per-tenant attribution: recorded in both the run record and every egress record of the run — multi-team evidence attribution becomes a direct grep. Absent when unset; concurrent jails sharing one audit file stay separable |

## `cell doctor` — why can't this host jail?

One JSON object probing exactly what the multi-host matrix learned the hard
way: the definitive test is attempting `unshare(CLONE_NEWUSER)` itself
(errno distinguishes kernel-missing `EINVAL` from policy-blocked `EPERM`),
the rest is hint-gathering — seccomp mode, the debian-family
`unprivileged_userns_clone` sysctl, `max_user_namespaces`, docker detection.
The verdict carries a `fix` field with the specific remediation:

```
$ cell doctor
{"type":"doctor","verdict":"blocked","why":"a seccomp filter intercepts
unshare — typical inside docker with the default profile",
"fix":"docker: add --security-opt seccomp=unconfined --security-opt apparmor=unconfined", ...}
```

Verified accurate in the environments that motivated it: default docker
reports `blocked` with the seccomp fix; the same container with the fix
flags reports `ok`. Being JSON, an agent can self-remediate or escalate
with the exact reason instead of a bare exit 91.

## Profiles — named flag bundles

Real brokerage invocations are four flags deep and nobody types them twice.
A profile is a file of flags at `~/.config/cell/profiles/NAME`
(`$XDG_CONFIG_HOME/cell/profiles/NAME` if set) that `--profile NAME` expands
textually into the command line, exactly where the flag appears:

```
# ~/.config/cell/profiles/github-agent
--net proxy
--egress-only api.github.com:443
--egress-only github.com:443
--credential api.github.com:Authorization=Bearer env:GH_TOKEN
--label team-alpha
```

```sh
cell run --profile github-agent --bind ~/proj:/work:rw -- python3 sync.py
```

One flag per line: `--flag value` (the value keeps the rest of the line, so
`--label` may contain spaces) or a bare boolean flag like `--ssh-agent`.
`#` lines are comments. Semantics are pure expansion: repeatable flags
accumulate, later singular flags win — so CLI flags placed **after**
`--profile` override the profile. The expansion echoes to stderr (silenced
by `--quiet`) because nothing in cell is hidden.

Fences, all fail-closed with exit 80: unknown flags inside a profile are
usage errors naming the profile and line number; profiles cannot nest;
names may not contain slashes or `..`; a `--profile` appearing after `--`
is payload text and never expands. The policy hash in audit evidence is
computed over the expanded flags, so evidence is unaffected by whether a
flag came from a file or the command line.

## Updating cell itself

`cell update` follows the cli-update-spec with GitHub releases as the version
endpoint. The version identity is content, not semver: `sha256[:12]` of the
binary itself, so identical bytes are identical versions and there is nothing
to forget to bump.

```sh
cell update --check   # exit 0 current, exit 5 update available — no download
cell update           # download, verify hash, smoke-test, atomic swap
cell update --force   # re-install even when current (repair a corrupt binary)
```

The swap keeps `.bak` next to the binary for one-command rollback. cell never
escalates: a binary not writable by the invoking user fails typed with exit 90
rather than reaching for sudo — install into a user-writable path instead.
This is the one code path that needs `curl` or `wget` and network access; the
jail itself never does.

## Tamper-evident evidence

Every record in the audit log ends with a `"chain"` field: the sha256 of the
previous line's chain concatenated with this record's text (64 zeros for the
first line). Writers serialize with `flock` around read-tail + append, so
concurrent cells sharing one log can never fork the chain.

```sh
cell audit --verify            # {"ok":true,"lines":N,"chained":N,...}
```

What this proves, honestly: any surgical edit, deletion, reordering or
insertion anywhere in the history invalidates verification at exactly the
line where continuity breaks. What it does not prove: anything against the
host operator, who can always rewrite the whole file — **anchoring** is what
turns tamper-evidence into tamper-proofness: copy the `head` hash from
`--verify` output anywhere off-host (another machine, a pasted message, a
hart page), and any later rewrite of history fails verification against the
anchored head. Legacy unchained lines from pre-0.10 logs are tolerated and
counted as `unchained`, never silently trusted.

The format is implementation-independent — fixed-length hex makes the
concatenation unambiguous, so verification never depends on cell itself:

```python
# recompute externally: chain = sha256hex(prevchain + record_without_chain_field)
```

## Exit codes

| code | meaning |
|---|---|
| 0-125 passthrough | the payload's own exit status, propagated unchanged |
| 91 | namespace/userns setup failed |
| 92 | rootfs assembly failed |
| 93 | bind mount failed (does the source exist?) |
| 94 | security-layer setup failed |
| 95 | exec of the payload failed |
| 80 | usage error (bad arguments) |
| 110 | internal error |

**Collision warning:** payload exit statuses pass through the same 0-127
namespace as the cell-reserved codes above — a payload exiting 93 is
indistinguishable from a jail bind failure if all you read is `$?`. Wrappers
that branch on exit codes MUST use `--status-file`:

```
cell run --status-file /tmp/st.json -- cmd args...
```

One JSON object, written atomically (tmp+rename) by the host parent before
cell exits:

```json
{"v":1,"outcome":"exit","exit_code":93,"duration_ms":4}
```

`outcome` is one of:

| outcome | meaning | extra fields |
|---|---|---|
| `exit` | payload completed normally — `exit_code` is the payload's own status, even 80/91-95/110 | `exit_code` |
| `signaled` | payload died on a signal | `signal`, `exit_code` (128+sig, shell convention) |
| `setup_failure` | the jail itself failed before exec | `stage` (1-5) |
| `internal` | unexpected reap state | — |

Any outcome also carries `"oom": true` when `--mem` is enforced by a cgroup
and the kernel killed a process of the cell for it. Without the field there was
no such kill (a bare signal 9 does not say which).

File absent + exit 80 means a usage error (arguments failed to parse before
any spawn). One kernel-semantics note: a payload running as pid 1 of its
namespace cannot be killed by signals sent from *inside* the jail — including
itself (`kill -KILL $$` is a no-op). Kernel-generated faults (segfaults) and
signals from the host parent do land.

Errors are typed JSON on stderr with suggestions, per the cli-output-spec:

```json
{"ok":false,"error":{"code":91,"type":"precondition_failed",
 "message":"jail setup failed: namespaces/uid-map — unprivileged user namespaces may be unavailable on this host",
 "recoverable":false,"suggestions":["check /proc/sys/kernel/unprivileged_userns_clone or run cell feedback"]}}
```
