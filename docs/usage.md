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
| `--mem SIZE` | none | memory cap; sets swap to zero too, because `memory.max` alone reclaims into swap instead of killing |
| `--no-cgroup` | — | skip resource limits entirely |

### Egress policy (`--net proxy`)

| flag | meaning |
|---|---|
| `--egress-allow HOST` | exception for a private/loopback address that policy would otherwise deny. Repeatable. |
| `--egress-only HOST` | restrict egress to the named hosts, everything else denied. Repeatable. |
| `--proxy-port N` | loopback port the in-jail proxy listener uses (default 8118) |

The proxy resolves each destination **once**, checks policy against the
packed IPv4, then dials the literal address — there is no DNS-rebinding
window. Private, loopback, link-local and carrier-grade-NAT ranges are
denied by default, which makes the proxy useless as an SSRF bridge into
host or LAN services.

### Running cell inside docker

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

## Exit codes

| code | meaning |
|---|---|
| 0-125 passthrough | the payload's own exit status, propagated unchanged |
| 91 | namespace/userns setup failed |
| 92 | rootfs assembly failed |
| 93 | bind mount failed (does the source exist?) |
| 94 | security-layer setup failed |
| 95 | exec of the payload failed |

Errors are typed JSON on stderr with suggestions, per the cli-output-spec:

```json
{"ok":false,"error":{"code":91,"type":"precondition_failed",
 "message":"jail setup failed: namespaces/uid-map — unprivileged user namespaces may be unavailable on this host",
 "recoverable":false,"suggestions":["check /proc/sys/kernel/unprivileged_userns_clone or run cell feedback"]}}
```
