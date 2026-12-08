# cell

<p align="center"><img src="docs/icon.svg" width="112" alt="cell — a membrane-bound cell, the isolation boundary"></p>

**[javimosch.github.io/cell](https://javimosch.github.io/cell/)** — documentation, quickstart, security model

The primitive-cell jail: a single 41 KB binary that runs a command inside raw
Linux kernel isolation — no daemon, no root, no runtime dependencies, no Docker.

```
cell run [flags] -- cmd [args...]
```

Measured on a 6.8 kernel laptop: **~4 ms per jail**, end to end (create,
isolate, exec, reap) — 20 jails in 81 ms. A Firecracker microVM sandbox takes 50–130 ms to create;
a Docker container 300 ms–1 s.

## What isolates the payload

| Layer | Mechanism |
|---|---|
| filesystem | pivot_root onto a fresh tmpfs; host tree detached and unreachable — not merely hidden |
| system dirs | `/usr` `/bin` `/lib` `/lib64` bind-mounted **read-only**; `/bin`-style symlinks replicated |
| secrets | host files simply do not exist inside; environment scrubbed to a baseline (PATH/HOME/TERM), pass-through is opt-in per variable |
| processes | own pid namespace — the payload is pid 1, no host process is visible or signalable |
| network | own net namespace, loopback-only, loopback brought up; no external route at all |
| syscalls | seccomp-bpf blocklist (EPERM): mount/pivot_root/chroot, module loading, kexec, bpf, perf, io_uring, keyctl, userfaultfd, the new mount API, and more; non-x86-64 ABIs killed (x32 bypass) |
| devices | only null/zero/full/random/urandom, individually bound |
| ipc/uts/cgroup | fresh namespaces; hostname set inside |
| fd hygiene | inherited host fds are closed with close_range before exec — the payload gets exactly 0/1/2 |
| privileges | no_new_privs, uid 0 inside mapped to the unprivileged host user outside |
| resources | cgroup v2 best-effort: `pids.max` default 512, optional memory cap (with swap closed off — `memory.max` alone just swaps), optional cpu cap (`--cpu`, needs the cpu controller delegated to the user; otherwise a warning and the audit says `partial`) |
| signals | terminal-true forwarding to the payload's process group, grace then SIGKILL; payload's own traps work; orphans die with the jail (pid-ns semantics) and the jail dies with the parent (pdeathsig) |
| signal hygiene | payload starts with all dispositions reset to default — ignored-signal inheritance cannot break trap handling |
| write control | opt-in `--strict-writes` landlock layer: writes only in scratch areas + rw binds |

## Usage

```
cell run -- python3 script.py
cell run --net host -- curl https://example.com      # opt into host networking
cell run --bind ~/project:/work:rw --workdir /work -- make
cell run --env GITHUB_TOKEN -- ./needs-the-token
cell run --hostname builder -- bash
```

Flags: `--net none|host|proxy` · `--bind SRC:DST[:ro|rw]` · `--workdir PATH` ·
`--env KEY` · `--env-set KEY=VALUE` · `--hostname NAME` · `--pids N` · `--mem SIZE` · `--cpu N` ·
`--no-cgroup` · `--strict-writes` · `--no-seccomp` · `--egress-allow HOST` ·
`--egress-only HOST` · `--proxy-port N` · `--audit PATH` · `--no-audit` · `--quiet`

## Entering a running jail (`cell exec`)

```sh
cell run --hostname job -- ./long-task &      # $! is the jail
cell exec $! -- sh -c 'ls /tmp; cat /proc/self/status'
```

- The command joins the jail's namespaces, its root, its cgroup and its
  environment.
- It gets `no_new_privs` and the seccomp blocklist, unless the jail was
  started with `--no-seccomp`.
- Its exit status passes through.
- A jail started with `--strict-writes` is refused: landlock cannot be
  applied to a process that enters from outside.
- This is how colony implements `kubectl exec`.

## Mediated egress (`--net proxy`)

The middle ground between no network and host network: the jail keeps its
private loopback-only namespace, but the child creates a TCP listener inside it
and passes the fd to the host parent before exec (SCM_RIGHTS). The payload's
proxy environment points at that listener; the parent — outside the sandbox —
accepts it and runs a CONNECT + plain-HTTP forward proxy in machin.

Policy is applied to the resolved IPv4, which is then dialed literally: no
second resolution, so DNS rebinding has no window. Private, loopback,
link-local, CGNAT, multicast ranges are denied by default — the proxy cannot
be used as a bridge into host loopback or LAN services (SSRF). `--egress-allow`
punctures exceptions, `--egress-only` restricts to a named set. Every
connection decision is an audit record: host, ip, port, action, byte counts.

Limits: proxy-unaware programs get nothing (that is the point); no arbitrary
TCP/UDP; CONNECT tunnels TLS end-to-end so the proxy cannot inspect or inject
inside TLS — credential brokerage is a different design (a plain local endpoint
the parent upgrades). The relay uses machin 0.149 sock_read/sock_shutdown for
proper TCP half-close semantics.

Granular write control inside a workdir needs no special machinery: nest binds —
`--bind ~/proj:/work:rw --bind ~/proj/.git:/work/.git:ro` makes code writable
while `.git` (hooks, config, history) stays read-only.

Exit codes: the payload's own status passes through; cell's own failures are typed —
80 usage, 91 namespaces/uid-map, 92 rootfs, 93 bind, 94 pivot/seccomp, 95 exec.
Errors carry the cli-output-spec JSON shape on stderr; `cell help-json` emits the
machine-readable catalog and `cell guide` the embedded operator manual.

## Evidence

Every run appends one JSONL record to `~/.local/state/cell/audit.jsonl`
(`--audit PATH` to relocate, `--no-audit` to opt out): timestamp, argv, policy
(binds, limits, net mode, seccomp/landlock state), a policy hash for answering
"same policy?", cgroup/landlock enforcement outcomes, duration, and how it ended
(exit / signal / setup failure). Failed launches are recorded too — a denied
launch is evidence. Environment variable *values* never appear, only key names.
`cell audit --last 20` reads the log.

## Design constraints

- **rootless**: everything rides on unprivileged user namespaces; nothing needs sudo
- **no runtime deps**: no runc, no bwrap, no Docker, no image pulls; system
  binaries are projected from the host read-only
- **evidence**: `tests/threat.sh` is a 48-check containment harness (escape
  attempts, secret access, egress policy and SSRF, fd leaks, audit integrity)
  that must stay green

## Honest limitations (v0.4)

- shared kernel with the host — this is containment for semi-trusted workloads,
  not a hard boundary against a determined kernel-exploiting attacker (that is
  what microVMs buy you, at 10–20× the startup cost)
- cgroup limits are best-effort: they need a writable cgroup v2 delegation
  (fine on systemd desktops, often absent on servers) and cell warns rather
  than silently claiming enforcement
- egress mediation covers proxy-aware HTTP/HTTPS only; no arbitrary TCP/UDP/DNS
- x86-64 only (seccomp arch check kills everything else by design)

## Related

[spore](https://javimosch.github.io/spore/) explores the other end of the
isolation spectrum: a small KVM supervisor, also in machin, that brings
its own kernel instead of sharing the host's. Early research, not a
product. cell shares the host's kernel; spore doesn't.

## Build and test

```
./build.sh          # needs machin >= 0.149 on PATH; produces build/cell
./tests/threat.sh   # 20 containment checks
./tests/exec.sh     # cell exec: entering a running jail
```

Source layout: `src/cell.src` (MFL CLI) + `src/shim.h` (the C syscall
choreography, bound through machin's FFI) — the same split as runc's
go/nsexec.c, one language for orchestration, C for the clone dance.
See `docs/design.md`.
