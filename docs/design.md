# cell — design notes

## Why this exists

The Sosie Fabric validation track (see the sosie hart chain) concluded that
runtimes are commodity but left one technical question open: can a primitive
cell — raw Linux namespaces, no VM, no container runtime — be built cleanly in
machin, and what would it cost? cell is that spike. It answers: yes, and the
result is ~8 ms per jail in a 41 KB binary.

## Architecture

```
cell (machin CLI, single-threaded)
  └── cell_run()  [src/shim.h, static C bound through the FFI]
        ├── mkdtemp staging dir
        ├── clone(CLONE_NEWUSER|NEWNS|NEWPID|NEWIPC|NEWUTS|NEWCGROUP|NEWNET)
        ├── parent: /proc/pid/setgroups=deny, uid_map, gid_map, sync byte
        │     then waitpid; error pipe distinguishes exec-success (EOF)
        │     from setup-failure (stage:message)
        └── child (pid 1 of the jail):
              fd hygiene (close_range, keep 0/1/2 + errpipe)
              MS_PRIVATE /            — nothing propagates back
              tmpfs new root          — 64m, mode 0755
              ro binds /usr /lib…     — symlink replication for merged-usr
              minimal /etc            — passwd/group/nsswitch only, no secrets
              /dev subset             — individual binds (mknod impossible in userns)
              /proc, /tmp, /dev/shm   — fresh, nodev/nosuid(/noexec)
              pivot_root + MNT_DETACH — host tree unreachable
              loopback up             — private netns, safe
              no_new_privs            — then seccomp blocklist
              clearenv + allowlist    — scrubbed baseline
              execvp
```

## Why clone() and not unshare()

clone() creates the child inside the namespaces atomically — no intermediate
state where the parent process itself is half-namespaced, no threading
questions (machin is single-threaded until the first `go` statement, verified,
but clone is robust regardless). The cost is the classic uid_map dance: the
host-side parent must write the child's maps before the child proceeds, hence
the sync pipe.

## Why a C shim inside a machin binary

The same reason runc has nsexec.c: the clone dance is syscall choreography
that has to happen in exactly one process context, in order, with raw
pivot_root/seccomp/BPF access. machin's FFI binds static C functions from a
header directly into the single binary — the shim is not a runtime dependency,
it is compiled in. machin does what it is good at (CLI, config, exit codes,
agent-first surface); C does the forty syscalls. This was the open feasibility
question from the validation track and the answer is unambiguous.

## seccomp policy shape

Blocklist, not allowlist. An allowlist strict enough to matter breaks dynamic
linkers and language runtimes in ways that differ per payload; the threat
model here is semi-trusted agents, so the filter removes escape machinery and
kernel attack surface (mount, bpf, io_uring, keyctl, kexec, modules, perf,
userfaultfd, the new mount API…) and EPERMs rather than kills, so probes
don't crash legitimate programs. The arch check kills non-x86-64 ABIs —
without it the x32 syscall bit renumbers everything and bypasses the list.

## Threat model boundary

Shared kernel. A payload that exploits a Linux kernel vulnerability owns the
host. cell is the right shape for semi-trusted agents (prompt injection,
overeager automation, accidents, supply-chain nuisance) and the wrong shape
for hostile multi-tenant execution — that needs KVM. The honest comparison:

| | cell | microVM (firecracker) | docker |
|---|---|---|---|
| startup | ~8 ms | 50–130 ms | 300 ms–1 s |
| boundary | shared kernel | hardware virt | shared kernel |
| deps | none | KVM + images | daemon + images |
| binary | 41 KB | — | — |

## Deferred, deliberately

- cgroup v2 limits (rootless delegation varies per host; needs detection)
- egress filtering (netns + slirp/veth + policy — the credential-broker layer)
- landlock on rw binds (granular write restrictions inside a bound workdir)
- audit evidence log (the surviving wedge from the go/no-go: policy/evidence
  above the runtime, not the runtime itself)
- signal forwarding polish (SIGINT/SIGTERM reach the payload today through
  the process group, but parent-side forwarding is not explicit)


## v0.2 lessons (2026-11-30)

**Signals are the hard part of sandboxing, not namespaces.** Four findings,
each proven by a failing test before the fix:

1. pid-namespace init is signal-protected by the kernel: a payload without a
   handler is unaffected even by a perfectly delivered SIGINT. Forwarding must
   escalate to SIGKILL after a grace window.
2. Interactive signal semantics target the process *group*, not the leader.
   The child becomes a session leader at setup and forwarding uses
   `kill(-pgid)`, so traps in `sh -c 'trap…; sleep'` style payloads fire
   exactly as they would on a terminal.
3. Ignored dispositions survive execve, and shells run background jobs with
   SIGINT ignored — so a jail that doesn't reset dispositions hands every
   payload a corrupted signal environment, and POSIX then *forbids* trapping
   those signals. The child resets all dispositions and the mask before exec.
4. Blocking waitpid stays free of polling cost; the escalation poll only runs
   after a signal has actually been forwarded.

**`memory.max` is not a memory cap on a host with swap.** The kernel reclaims
into swap instead of OOM-killing. The cap only bites with `memory.swap.max=0`
alongside. This cost a test cycle to learn.

**Landlock's union semantics mean no exceptions.** Rules in one layer OR
together, so "rw everywhere except .git" is inexpressible. The correct granular
mechanism turned out to be the mount namespace itself: nested ro binds over rw
trees, stronger than landlock for that case since the ro parent also blocks
rename/unlink. Landlock remains as the opt-in `--strict-writes` layer for a
different guarantee: writes only in declared areas, full stop.

**Performance notes:** cgroup cleanup retries and waitpid polling cost 4×
jail latency (33 ms) — fixed to ~4 ms by a blocking-waitpid fast path and
cheap leaf cleanup. Measure after every "correctness" change.

## v0.3: evidence (2026-11-30)

The audit record is written by the host-side parent after the jail is reaped,
never by the payload or the jail init — evidence cannot be tampered with from
inside. Design rules: best-effort (an audit failure warns but never changes the
run), complete (failed launches are recorded — a denied launch is evidence),
secret-aware (env VALUES never appear, only key names; argv is recorded whole
because a command line is already visible in shell history and ps on the same
trust domain), append-only (one `open(O_APPEND)` + one `write()`).

The landlock status needed a channel from child to parent for the record, and
fd hygiene (close_range of everything above fd 3) rules out a new pipe. The
errpipe — already pinned at fd 3 — carries a single-letter pre-exec status byte
instead: cell_die failure messages start with a digit, the status byte is a
letter, and because cell_die is fatal a late failure simply appends behind the
byte. One pipe, both protocols.

The policy hash is FNV-1a over a canonical serialization of the config. It is
a fingerprint for answering "did these two runs execute under the same
policy?", not a security primitive — env values are hashed as keys only, so a
rotated secret does not invalidate policy comparisons.

cli-output-spec conformance moved the jail-setup exit codes from 81-85 to
91-95: setup failures are precondition/resource errors, not input validation.
The payload exit passthrough can still collide with cell's own codes — the
audit record's outcome field is the unambiguous source, documented in the
guide. Conformance checked with cli-spec-conformance: output + guide specs all
pass; the daemon spec is intentionally out of scope (a daemon is a permanent
non-goal).

## v0.4: mediated egress (2026-11-30)

The architecture owes everything to the machina kvm-egress coordination note:
no packet or TCP code, because cell is a namespace jail rather than a VM. The
jailed child creates a TCP listener on loopback inside the private netns and
passes it to the host parent over a unix socketpair (SCM_RIGHTS) before
close_range and exec. The socket object lives in the jail's netns — payloads
connect to it — but the parent accepts, so the proxy and its policy run
outside the sandbox with no in-jail process at all. cell_run split into
cell_spawn/cell_wait so the proxy runs concurrently with the payload.

Policy correctness rests on resolve-once-dial-literal: the C shim resolves
the CONNECT host (getaddrinfo FFI, packed IPv4 over the existing type
channel), machin checks the address against the private-range policy, then
dials the literal — no second resolution, no DNS rebinding window. The second
block is structural rather than a firewall: the netns itself has no other
path. Which is why the harness mattering story of v0.4 is that CLONE_NEWNET
was gated on net==0 only — proxy mode shared the host network entirely, and
only the harness's loopback test caught it. The bug never shipped.

Known seams, all documented rather than hidden: byte counts are lower bounds
(forward-mode request bytes precede the pumps; a relay goroutine can leak to
its 300 s timeout because close() does not wake a blocked read in machin
0.148 — the exact finding in machina's machin-support note, fixed when
sock_shutdown lands); egress records race the reaper, so the parent grants a
2 s grace for in-flight connections; CONNECT tunnels are TLS-end-to-end
opaque, so credential brokerage needs a different design — a plain local
endpoint the parent upgrades, which is the v0.5-shaped question.
