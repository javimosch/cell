# verdict: cell inside docker — YES, with two flags and one shim fix

**2025-12-01 — spike complete. cell runs inside docker containers. No
architecture change, one small shim fix (proc fallback), two container
runtime flags required.**

## The question

MA remotefs (and similar) run their orchestrators in docker containers on
shared VMs. Can cell execute inside that nesting, or is the docker path
permanently closed?

## What was blocking it — three independent layers, now characterized

| layer | blocks | bypass |
|---|---|---|
| docker default **seccomp** | `unshare`/userns creation itself | `--security-opt seccomp=unconfined` |
| docker default **apparmor** (`docker-default` profile) | *all* mount operations, even a fresh tmpfs | `--security-opt apparmor=unconfined` |
| kernel **locked-mount protection** | fresh `/proc` mount — docker over-mounts sensitive proc paths in the outer userns, and the kernel refuses nested mounts that would expose what is underneath | shim fallback: recursive bind of the outer (already-masked) `/proc` |

The second one was the misdiagnosis trap: the initial failure read as a
mount-propagation problem (MS_PRIVATE EPERM), and even util-linux `unshare`
fails identically — but propagation was never the issue. AppArmor was
denying everything. probe.c/probe2.c in this directory isolate each layer.

## The shim fix (in src/shim.h, committed alongside this verdict)

Fresh `/proc` mount fails with EPERM → fall back to `MS_BIND|MS_REC` of the
outer `/proc`, with a stderr warning. Security reading, honestly:

- the bind inherits docker's masks — the dangerous paths stay hidden, that
  part is fine
- but proc is tied to the pid namespace it was mounted in: the jail sees
  **container-wide processes** rather than only its own. argv of sibling
  executions is visible; environ is not (uid separation holds). A real but
  mild downgrade — acceptable for the remotefs shape, recorded here because
  cell's rule is evidence over comfort.
- **follow-up:** this degradation is a stderr warning only, not the audit
  record. The audit should gain a `proc: fresh|bound` field — evidence
  integrity is the product. Same gap as the cgroup warning before it was
  wired into evidence.

## Verified working inside docker (curlimages/curl, static cell)

- jail executes, uid 0-in-jail, `/etc/shadow` absent
- `--net proxy --egress-only github.com`: `curl github.com` → **200**,
  `curl gitlab.com` → **denied (000)**
- degradation warnings visible: cgroup delegation, bound /proc

## The honest cost

`seccomp=unconfined` + `apparmor=unconfined` strip the **container's own**
outer defenses. The trade is acceptable only under this reading: docker is
the packaging/orchestration layer, cell is the security boundary — the
semi-trusted payload never runs unjailed, and the orchestrator was always
trusted code. If the container itself is part of the threat model (defense
in depth against orchestrator compromise), the surgical refinement is a
custom seccomp profile adding just `clone/clone3/unshare` and an apparmor
profile allowing mount — both possible, unbuilt here. Also unverified:
rootless docker, gVisor, and kubernetes' restricted profiles — each is its
own micro-spike when adoption demands it.

## What this unlocks

Path B for remotefs exists: orchestrator in docker, per-execution cells
inside. The MA multi-org answer no longer requires restructuring the
deployment — the compose service needs two security-opt lines and a cell
binary mounted in.

## Follow-ups, in order of value

1. `proc: fresh|bound` in the audit record (evidence honesty)
2. threat harness run *inside* docker — the harness validates containment
   per environment; nested is now an environment that matters
3. surgical seccomp/apparmor profiles as the production-grade alternative
   to `unconfined`
4. then spike-orchestrator: the remotefs simulation itself
