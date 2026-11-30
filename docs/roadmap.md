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

## v0.4 — networked

Egress beyond all-or-nothing. Design round first; the candidates:

- optional slirp4netns/pasta integration — packet-level connectivity, no
  mediation value, external dependency (against the zero-dep ethos but cheap)
- **parent-side terminating proxy** — the jail's only network path ends in a
  proxy living in the cell parent, outside the sandbox: protocol-aware policy,
  the structural point where credential brokerage belongs later. Shares its
  userspace-networking problems with machina's kvm-net spike; design as a
  reusable machin component, informed by what that experiment proves.

This is a research-heavy item and is allowed to take several iterations.

## v0.5 — hardened edges

- multi-host verification matrix (rbm machines, AMD/Intel, kernel spread —
  seccomp and userns behavior are host-sensitive)
- mutant testing in the sosie/machina style: planted shim bugs must fail the
  harness
- static build option, cli-update-spec self-update if distribution warrants it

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
