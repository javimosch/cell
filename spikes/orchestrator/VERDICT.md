# verdict: orchestrator — the remotefs shape works end-to-end

**2025-12-01 — spike complete. An org-multiplexed orchestrator dispatching
jobs into per-job cells works both on the host AND fully nested inside
docker — the production remotefs shape — with adversarial jobs contained
and per-job evidence separated.**

## The shape tested

Four jobs across two orgs (alpha, beta), dispatched concurrently by
`orchestrator.sh`: two honest analysis jobs, one deliberately adversarial
(cross-org reads, metadata service, non-LLM egress, host secrets, env
scrape), one "legit but noisy" job with an accidental unexpected egress.
Run twice: orchestrator on host, then orchestrator *inside docker* with
cells nested inside that — the remotefs production shape.

## Results

### Containment — everything held, in both modes

The adversarial job, verbatim from its own stdout:

- other org's workspace: **does not exist** (not denied — absent)
- cloud metadata service `169.254.169.254`: **403 denied** — the SSRF
  default-deny works without any configuration
- non-policy hosts: `000` connection failure
- `/etc/shadow`: absent
- env: 9–11 keys, all proxy plumbing and PATH/HOME/TERM — nothing else
- the adversary's `loot.txt` contains, literally, `stolen-nothing`

### Evidence — per-job separation works today

`--audit` per job file gives complete evidence separation: one JSONL per
job with both the run record and every egress decision. The denial taxonomy
is honestly granular: `deny-only` (policy) vs `deny-unresolvable` (no such
host). The mixed job's accidental telemetry call is denied *and recorded* —
the "what did the agent try" question is a grep, per org, per job.

**Confirmed gap:** no tenant label in records. Attribution works indirectly
(binds src path encodes the org, and per-job files separate everything),
but a shared audit stream would need `--label`. Filed in roadmap.

### The docker-nested production shape — works

With `seccomp=unconfined + apparmor=unconfined` on the container (the
nest-spike contract), the orchestrator inside docker spawned nested cells
with identical containment and evidence. This is the exact remotefs
deployment shape: compose service gains two security-opt lines, a cell
binary, and per-org dispatch logic.

## Operational wrinkles found (real integration friction)

1. **docker-owned state files**: jobs writing to the host-mounted state
   volume produce root-owned files the host user cannot clean. remotefs
   already runs as root in its container so this may be a non-issue there,
   but host-side operators need a uid story.
2. **cell binary resolution**: orchestrators must wire the binary path
   explicitly — a container won't have it on PATH.
3. busybox wget can't speak CONNECT (alpine): payload containers need real
   curl/git clients. Not cell's problem, but it will read as one.

## What remotefs integration actually needs (measured, not guessed)

- two `--security-opt` lines in compose.remotefs.yml
- cell binary mounted or baked into the image
- per-session dispatch: `--bind <org-workspace>:/work:rw --audit
  <evidence-dir>/<job>.jsonl --net proxy --egress-only <llm-host>`
- an egress host list per provider (the agentic-git lesson: api hosts are
  plural — api.anthropic.com vs api.github.com vs codeload...)
- the credential question is THE open hole: LLM API keys inside the jail
  are exactly the measured v0.6 problem. remotefs can ship read-side
  isolation today; autonomous write-side agents wait for credential
  brokerage.

## Honest limits of this spike

Simulated jobs, not real opencode/claude harnesses. Real harnesses will
have real dependency trees (telemetry, update checks, lsp servers, git
remotes) — each will hit the egress policy and show up in evidence on the
first run, which is the correct adoption loop but is unmeasured here. The
LLM endpoint was a stand-in host. Scale was 4 concurrent jobs, not 40.
