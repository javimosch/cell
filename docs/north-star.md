# North star

> **Any command an agent writes can be run by prefixing one word — `cell` —
> with zero root, zero install beyond one binary, millisecond cost, and a
> complete evidence record of what happened. The user never has to decide
> whether to trust the command; they only have to decide what the jail may
> touch.**

## The test, concretely

A north star is only useful if it can be checked. Ours, in order of priority:

1. **Frictionless**: `cell run -- <cmd>` works on a stock Linux user account
   with nothing but the binary on PATH. No sudo, no daemon, no kernel modules,
   no images, no network fetch. If any step beyond copying the binary is ever
   required, the design has drifted.
2. **Fast enough to be invisible**: jail creation plus teardown stays under
   10 ms for a trivial payload on a developer laptop. Measured today: ~4 ms.
   A regression past 10 ms is a release blocker, not a footnote.
3. **Honest by construction**: every enforcement layer either verifies itself
   in `tests/threat.sh` or is reported as unavailable in the output. A silent
   security property — one that can fail without the user knowing — is treated
   as a bug with the same severity as an escape.
4. **Complete evidence**: for every execution there exists a record answering
   what ran, with which policy, what it cost, how it ended — produced by the
   runtime itself, not reconstructed afterward.
5. **Boring to audit**: the entire implementation stays small enough to read
   in an afternoon. As of v1.0 the core is ~3,300 lines of implementation —
   past the original under-1,000 aspiration, still a one-afternoon read. The
   constraint that matters is not the number but the test: one person can hold
   the whole mechanism in their head. Features that need more mechanism than
   they are worth are still refused, and the growth is audited at every release.. Features that need more mechanism than they are worth are refused.

## What we optimize against

The temptation is features. The actual risk is bloat hiding the boundary:
every runtime that started simple became a platform nobody can audit. cell's
compounding advantage is that the whole thing can be understood, so whenever a
proposal cannot explain itself in this repository's documentation, it does not
belong in the binary.
