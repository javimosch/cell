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
errpipe — already pinned at fd 3 — carries a two-letter pre-exec status
instead: byte one is the landlock state (N/A/U), byte two the proc state
(F fresh / B bound-outer fallback) — the record must say when nesting turned
process visibility container-wide. cell_die failure messages start with a
digit, the status bytes are letters, and because cell_die is fatal a late
failure simply appends behind them. One pipe, both protocols.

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

## v0.5: multi-host matrix + hardened edges (2026-11-30)

**The matrix justified itself completely.** Five hosts, three real bugs found,
one capability boundary mapped. Green on the dev laptop proved nothing.

### Matrix results (final)

| host | kernel | CPU | result |
|---|---|---|---|
| dev laptop | 6.8 | Intel | 48/48 (reference) |
| cloud VPS | 6.8.0-147-generic | Xeon Skylake | 45 pass + 3 skips, 0 fail |
| aws EC2 (Amazon Linux) | 6.1.188-amzn2023 | Xeon Platinum 8259CL | 45 pass + 3 skips, 0 fail |
| bare-metal server | 6.8.0-100-generic | Xeon E5-2699 v4 | 42 pass + 6 skips, 0 fail |
| two Proxmox LXC containers | 6.17.2-1-pve | i5-13400T / i5-12400T | **cannot run** — see below |

### What the matrix caught

1. **ro-bind remount EPERM on pre-6.6 kernels** (aws, 6.1-amzn). In a user
   namespace the kernel force-applies nosuid/nodev to binds of host filesystems
   and *locks* them; a remount that omits the locked flags reads as an attempt
   to clear them → EPERM. util-linux survives by copying existing flags into
   the remount; the shim now reads the bind target's flags back from mountinfo
   and carries them. Newer kernels relaxed this, which is why it never failed
   on 6.8/6.17 — kernel-behavior drift invisible to single-host testing.
2. **RHEL-family CA layout** (aws). curl there is compiled against
   `/etc/pki/tls/certs/ca-bundle.crt` and never looks at the Debian path. The
   jail now exposes `/etc/pki/tls/certs` and `/etc/pki/ca-trust` when present —
   explicitly *not* `/etc/pki/tls/private`, which is exactly the kind of host
   secret the jail exists to hide.
3. **TLS tunnels amputated by the relay** (aws fast-path timing). This was the
   documented machin 0.148 defect: `read_bytes` returns empty for EOF, timeout
   *and* reset, so the pump treated transient conditions as end-of-stream and
   the teardown killed both sockets mid-handshake (bytes_u2c 1448 then death).
   machin 0.149.0 released mid-session (the kvm-egress coordination work) with
   `sock_read`/`sock_shutdown`/`dial_timeout`; the relay was rewritten on them:
   terminal-only loop exit, proper TCP half-close propagation instead of
   amputation, bounded dial with failure reasons in evidence. bytes_u2c jumped
   to 5080 and TLS completes. **cell now requires machin ≥ 0.149 to build.**
4. **The LXC boundary**: the two Proxmox LXC containers in the matrix run without
   `nesting=1` in their features — user namespaces are blocked by the container
   runtime itself (`unshare` fails even as root). No kernel sysctl can fix it;
   it is a host-configuration capability boundary. cell cannot run inside an
   unprivileged LXC unless the host operator enables nesting. Documented, not
   worked around; enabling nesting is a host-operator decision, documented as such.
5. **Docker nesting is possible, unlike LXC — but three independent layers were
   in the way** (spikes/nest/). Docker's default seccomp blocks userns creation;
   docker's default AppArmor profile blocks *all* mount operations (the
   misdiagnosis trap: the failure reads as mount-propagation EPERM, and even
   util-linux `unshare` fails identically — but propagation was never the
   problem); and the kernel's locked-mount protection forbids a fresh `/proc`
   over docker's masked paths. The first two need
   `--security-opt seccomp=unconfined --security-opt apparmor=unconfined` on the
   container; the third needed a shim fallback — fresh-proc EPERM now binds the
   outer (already-masked) `/proc` with a warning. The degradation is real: the
   jail sees container-wide processes. The flags strip the container's own
   defenses, which is only acceptable under the reading "docker is packaging,
   cell is the boundary" — the semi-trusted payload never runs unjailed.
6. **Harness host-capability artifacts**: the bare-metal host runs as root with no cgroup
   delegation (honest detection warned correctly) and its primary IP is public,
   so "LAN is RFC1918" test premises are wrong there. The harness is now
   capability-aware: cgroup tests skip when delegation is absent, LAN tests
   skip when the host IP is not private. Skips are visible, never silent.

### Mutant testing

7/7 planted mutants caught by the harness (no NEWNET, no seccomp, no pivot
detach, env leak, fd leak, policy bypass, audit inversion). The harness
provably fails when isolation breaks — the sosie-style negative control.

### Operational findings

- remotecmd `cp` leaks the destination fd in the daemon, leaving freshly copied
  binaries ETXTBSY. Workaround: copy to a staging name, `cp` on-target (a fresh
  inode — `mv` is NOT enough, the leaked fd follows the inode). Reported shape
  for a remotecmd fix.
- The static binary works everywhere tested (5 host glibcs) — but that is
  because the matrix hosts all have glibc whose runtime NSS modules match
  closely enough. musl remains blocked by machin's openssl header dependency.
  Default distribution stays dynamic + static-convenience binary with the
  documented caveat.
