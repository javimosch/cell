# spike: cell inside docker (nest)

**Status: complete — 2025-12-01 — answer: YES, see [VERDICT.md](VERDICT.md)**

Can cell run inside docker containers? Binary-outcome R&D spike.

- `probe.c` — isolates which namespace/mount operations survive nesting per
  security-flag combination
- `probe2.c` — proc-mount variants: fresh (denied) vs bind of outer /proc (works)
- `VERDICT.md` — the full write-up: three independent blocking layers, the
  shim fix, the honest cost of the required flags, follow-ups

Build probes: `gcc -static -O2 -o probe probe.c`
