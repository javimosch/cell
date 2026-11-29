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
