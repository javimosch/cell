# Roadmap

Each version is a usable state, not a milestone of partial features. The order
is chosen so that every layer makes the next one possible.

## v0.1 — the jail exists · done

clone-dance namespaces (user/pid/mount/ipc/uts/cgroup/net), pivot_root onto a
fresh tmpfs with read-only system binds, scrubbed environment, fd hygiene via
close_range, no_new_privs + seccomp blocklist (x32-safe), semantic exit codes.
~8 ms per jail, 20/20 threat harness.

## v0.2 — trustworthy · done

The jail does what it claims, verifiably:

- cgroup v2 best-effort limits: `pids.max` default 512, memory cap with swap
  closed off, honest unavailability warnings
- terminal-true signals: process-group forwarding, grace then SIGKILL
  escalation, disposition reset before exec, pdeathsig parent-death protection
- `--strict-writes` landlock layer; nested ro binds documented for granular
  workdir protection (the `.git` pattern)
- waitpid fast path: ~4 ms per jail, 31/31 harness

## v0.3 — evidence · done

Every execution leaves a record produced by the runtime itself:

- JSONL audit log: timestamp, argv, policy config, cgroup/landlock enforcement
  outcomes, duration, exit/signal/stage_fail — written by the host parent,
  secret-aware (env keys only), failures recorded. Default
  `~/.local/state/cell/audit.jsonl`, `--audit PATH`, `--no-audit`
- FNV-1a policy hash per record — "same policy?" is answerable
- cli-output-spec conformance: typed JSON errors, exit code remap 81-85 → 91-95,
  spec-shaped help-json catalog, `version --json`; cli-guide-spec `guide`
  command embedded in the binary; checker green on both specs
- relay-only `feedback` command per cli-feedback-spec

## v0.4 — networked · done

`--net proxy`: the in-netns listener fd passed to the parent (SCM_RIGHTS), a
CONNECT + plain-HTTP forward proxy in machin, resolve-once-dial-literal policy
(private/loopback/link-local/CGNAT denied — no SSRF bridge), `--egress-allow`
exceptions, `--egress-only` restriction, per-connection egress audit records
with byte counts. No packet or TCP code needed — exactly as the machina
kvm-egress coordination note predicted; the two projects meet at this
policy/relay layer. The harness caught a critical bug during development:
CLONE_NEWNET was only applied to net=none, so proxy mode briefly shared the
host network — evidence the harness earns its keep.

## v0.5 — hardened edges — done 2026-11-30

- multi-host matrix done: 5 hosts, 3 real bugs found and fixed (pre-6.6
  remount locked-flags EPERM, RHEL CA layout, relay amputation of TLS
  tunnels), one capability boundary mapped (unprivileged LXC without
  nesting=1 blocks userns entirely — unprivileged LXC containers cannot run cell). Harness is
  now capability-aware (skips, never silent failures). Full details in
  design.md v0.5 section.
- mutant testing done: 7/7 planted mutants caught.
- static build: works and matrix-verified on 5 glibc hosts; distribution
  stays dynamic + static-convenience with the documented glibc-NSS caveat.
  musl blocked by machin's openssl header dependency. cli-update-spec
  deferred until distribution exists.
- consequence: **cell now requires machin >= 0.149** (sock_read/sock_shutdown/
  dial_timeout) — the relay rewrite depends on them.

## Remaining scope (assessed 2026-11-30, post-v0.5)

Sized honestly. Nothing here blocks cell being useful today.

### v0.6 — credential brokerage · core done 2026-12-01

CONNECT tunnels TLS end-to-end, so the parent proxy can meter but never
inject: a payload that needs a GitHub token must carry it inside the jail,
which defeats the isolation point. The agentic-git spike measured this
(spikes/agentic-git/VERDICT.md): the failure is not exfiltration — scoped
egress handles that — it is that the token is omnipotent on the one host
the workflow must allow; a throwaway-repo token read every other repo of
the owner from inside the jail without leaving the egress policy. The direction already sketched in
design.md: payload talks plain HTTP to a loopback endpoint, the parent
terminates policy, injects the credential host-side, and upgrades to TLS
upstream. The jail never sees the secret. This is the evidence-layer wedge
the sosie go/no-go left standing. Open design questions: header-injection
grammar per service, mitm-vs-plain upgrade tradeoffs, how evidence records
redaction. Size: large — a design round before any code.

**Shipped 2026-12-01**: `--credential HOST:HEADER=[PREFIX]env:VAR` — host-side
injection on the cooperative-plaintext path, verified end-to-end against the
GitHub API and the full git write path (clone+push private repo, zero
credential material inside the jail). Harness 57/57 with five injection
checks. See usage.md for recipes and docs/credential-brokerage.md for the
implementation deviations. Open follow-ups: SSH agent forwarding (did not
ride along), response-path credential-equivalents (documented residual),
`--label` tenant attribution still absent.

### Small, real, unglamorous

- relay `truncated` flag still appears for connections whose peer never
  closes after half-close; acceptable, documented.
- musl static blocked by machin's openssl header dependency — upstream
  machin issue, not ours.
- audit record should carry `proc: fresh|bound` (docker-nested degradation
  is a stderr warning only — evidence honesty gap, spikes/nest).
- `--label` for tenant attribution in audit records (spike evidence:
  multi-team attribution currently means parsing bind paths).
- port-aware egress policy is an open design question: `--egress-only
  github.com` currently permits CONNECT to any port on the host — ssh
  through the proxy is mechanically possible, verified. Feature or hole
  depends on intent; decide, document.
- docs gap: real GitHub workflows need codeload.github.com (and often
  api.github.com) alongside github.com in egress-only — minute-one adopter
  trip, belongs in usage.md examples.

### Use-case spikes (2026-12-01, series complete)

- spikes/agentic-git — read path + multi-team isolation work today;
  credential pain measured. VERDICT.md.
- spikes/nest — cell runs inside docker with two security-opt flags
  + the shim proc fallback. VERDICT.md.
- spikes/orchestrator — remotefs production shape: orchestrator in docker,
  per-org jobs in nested cells, adversarial job fully contained. VERDICT.md.
- spikes/llm-streaming — SSE through credential injection is incremental;
  python-openai accepts http base urls. Fixed bytes_c2u evidence bug.
  VERDICT.md.
- spikes/supply-chain — npm/pip installs verified; adversarial postinstall
  contained on every vector; pip two-host + npm unsafe-perm documented.
  VERDICT.md.
- spikes/real-harness — fx installer works (TAR_OPTIONS gotcha); the fx
  agent itself is blocked by https-validation, proxy-bypassing connectivity
  preflight, and no-DNS. Produced the v0.7 headline features below.
  VERDICT.md.
- spikes/am-pr-flow — the full autonomous PR loop in one jail: clone
  private, LLM edit, push, PR — zero credentials inside, server-verified.
  VERDICT.md.

### v0.7 candidates — from spike evidence

- **loopback reverse-injection listener** — DONE 2026-12-01 (v0.7): fx
  acceptance test passed, harness-pinned. Remaining candidates:
- (beads cell-6gr closed) historical: https-
  validating clients (fx and most serious agent harnesses) refuse plain-http
  base URLs for remote hosts but DO allow http://localhost. A dedicated
  loopback listener accepting origin-form requests, injecting, and dialing
  the configured upstream unlocks them — no MITM. The highest-value item
  in this backlog.
- **DNS story for proxy mode** — DONE 2026-12-01: policy-aligned DNS shim
  on loopback:53, egress-only-restricted resolution, fast NXDOMAIN for
  unlisted names. Direct-resolution preflights now fail truthfully.
- plain-HTTP forward without injection fails as confusing port-80 404
  (beads cell-k6v, P2) — typed denial or loud docs.

### v0.8 — DONE 2026-12-03

Everything below shipped; the release is breaking (migration in the notes):

- **deny-plaintext-forward** (cell-k6v): forward-mode plain HTTP to public
  port 80 without a credential is a typed denial with remediation header.
- **policy-aligned DNS shim** (cell-4dx): resolv.conf exists in proxy mode,
  loopback:53 answered parent-side, egress-only-restricted resolution.
- **--status-file** (cell-ipy): synchronous machine-readable outcome contract
  — payload exit codes no longer collide with cell-reserved 80/91-95/110
  for wrappers that read the file.
- **proc fresh|bound audit field** (cell-xho): docker-nesting proc fallback
  is evidence, not just a stderr warning.
- **port-aware egress** (cell-eou, BREAKING): host:port exact, host:* any,
  bare host now web-ports-80/443 only — CONNECT github.com:22 under a bare
  entry is denied. Update policies that relied on any-port bare entries.

### v0.9 — DONE 2026-12-03

- **--ssh-agent** (cell-ka2): host agent socket bind-mounted into the jail,
  git-over-ssh composes with port-precise egress (ssh.github.com:443),
  signing-oracle caveat documented as a first-class citizen.
- **cell doctor** (cell-vvt slice): JSON diagnostic for why a host cannot
  jail — actual unshare probe plus hint layer, concrete fix field. The musl
  half of cell-vvt stays upstream-blocked.

## v1.0 — the finish line: distribution is the feature

Planned 2026-12-03. The core promise is done and verified; what separates
cell from "complete" is that its best features are inaccessible and its
evidence promise is half-cashed. Four items, each small, then the cut:

1. **--profile** — named flag bundles in ~/.config/cell/profiles/. Real
   brokerage usage is a four-flag incantation nobody types twice; profiles
   make the best feature accessible. Pure flag expansion — boring-compatible.
2. **tamper-evident audit** — the vision says tamper-evident; what shipped
   is plain JSONL. Hash-chained records + `cell audit --verify`. Small
   implementation, cashes the promise, big story per line of code.
3. **harness kit** — the adoption lever that matters. Agents don't choose
   their sandbox; harnesses do. A claude-code pre-tool-use hook wrapping
   Bash execution in `cell run` with sane defaults, plus docs. Packaging,
   not kernel work.
4. **cell update** — cli-update-spec self-update. Deferred when static did
   not exist; it has since v0.5. Completes the cli-specs family.

Plus the cut itself: line-count audit against the north star's
read-in-an-afternoon claim (prune or consciously amend), the release, and
the demo artifact — 90 seconds of the agentic-PR loop with zero keys in
the jail. After v1.0 the marginal value moves from this repo to harness
integrations and showing up in agent-horror-story threads with receipts.

### Refused directions, consciously

Recorded so they do not get re-litigated every session:

- **inter-cell networking / orchestration primitives** — the Docker trap
  wearing a trench coat. The day cell grows veth pairs it is a runtime,
  and runtimes cannot stay boring-to-audit.
- **dynamic policy negotiation / approval prompts** — machinery violating
  the north star's first two tests. Payload needs more? Operator restates
  the policy. No negotiation protocol.
- **macOS/Windows ports** — Linux is where agents run. Chasing desktops
  doubles the audit surface for zero moat.
- **brokerage deepening** (response-path redaction, generalized request
  signing) — real but power-user-squared. Deferred until profiles land
  and someone actually asks.

### Conditional — only if distribution warrants

- cli-update-spec self-update, release binaries, install.sh. Distribution
  itself starts with the public repo (2026-11-30).

### Coordination items (not cell code)

- src/proxy.src is the shared MFL policy/relay component machina's
  coordination note predicted — offer it when kvm-net TCP lands.
- ~~remotecmd cp fd leak (ETXTBSY on fresh copies)~~ — done 2026-11-30:
  root-caused to parallel transfers (>5 MiB) never closing the shared
  writer, fixed and regression-tested in remotecmd-cli@749d273. The
  multihost.sh staging workaround stays as belt-and-braces; fleet daemons
  were updated to v2.9.0 on 2026-12-01 (all reachable Linux targets).

### Watch items, unchanged

machina kvm-net TCP milestone, demand for application-level egress evidence,
organic cell usage.

## Non-goals, permanently

- image format, registry, layering, orchestration, multi-host scheduling —
  that is the Docker trap; the validation evidence says runtimes commoditize
- hostile-multi-tenant promises — shared kernel, stated plainly forever
- a daemon — if a feature requires one, the feature does not belong in cell

## Watch items that could reshape this map

Tracked in the sosie go/no-go addendum: machina kvm-net TCP milestone (would
make supervisor-as-network real), user demand for application-level egress
evidence, organic cell usage. None of them accelerate this roadmap on their
own; they inform v0.4's design when it starts.
