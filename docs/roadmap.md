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
  nesting=1 blocks userns entirely — rbm21/rbm4 cannot run cell). Harness is
  now capability-aware (skips, never silent failures). Full details in
  design.md v0.5 section.
- mutant testing done: 7/7 planted mutants caught.
- static build: works and matrix-verified on 5 glibc hosts; distribution
  stays dynamic + static-convenience with the documented glibc-NSS caveat.
  musl blocked by machin's openssl header dependency. cli-update-spec
  deferred until distribution exists.
- consequence: **cell now requires machin >= 0.149** (sock_read/sock_shutdown/
  dial_timeout) — the relay rewrite depends on them.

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
