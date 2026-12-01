# spike: real-harness — real third-party software, really installed, really jailed

**Status: in progress** — 2025-12-01

## The question

Everything so far was simulated workloads or synthetic adversaries. Does cell
survive real software acquired the way users actually acquire it?

## Experiments

1. **fx (fx.sh)** — the canonical curl-pipe-installer dogfood: real installer
   script, real binary download, real runtime — all inside scoped egress.
   What hosts does the installer actually need? (prediction: more than one —
   installers redirect through github releases)
2. **opencode full agent harness** — the definitive dogfood: a real AI agent
   with an injected LLM credential doing a real task fully inside cell.
   Telemetry, update checks, LSPs — the audit log decides what it needs.
