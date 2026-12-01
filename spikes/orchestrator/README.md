# spike: orchestrator — the remotefs simulation

**Status: complete — 2025-12-01 — the remotefs shape works end-to-end, see [VERDICT.md](VERDICT.md)**

## The question

MA remotefs runs an orchestrator (in production: inside a docker container on
a shared VM) that executes agent workloads for multiple orgs. Simulate that
shape honestly: jobs tagged by org arrive at an orchestrator, each dispatched
into its own cell with per-org workspace, scoped egress, and per-job evidence.

## Hypotheses

1. An orchestrator can dispatch concurrent per-org jobs into cells with full
   isolation (already shown in agentic-git, but not orchestrator-driven).
2. Evidence can be separated per job via `--audit` per-run files — but
   attribution inside a shared audit stream has no tenant label (gap).
3. The full production shape works: orchestrator *inside docker* spawning
   nested cells (combines nest-spike flags with orchestration).
4. Friction surfaces will appear where real integration would feel them:
   audit attribution, workspace prep, egress host lists.

## Shape

```
orchestrator.sh /jobs-dir /state-dir
  for each job file <org>__<id>.sh:
    cell run --bind state/workspaces/<org>:/work:rw
             --audit state/evidence/<org>__<id>.jsonl
             --net proxy --egress-only <llm-endpoint>
             -- sh /job.sh
```

Jobs simulate agent behavior: read workspace, call "the LLM API" (an https
endpoint standing in), write artifacts. Some jobs are adversarial: they try
to read other orgs' workspaces, reach other hosts, or exfiltrate.
