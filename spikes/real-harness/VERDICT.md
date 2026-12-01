# verdict: real-harness — fx inside cell: installer YES, agent NO (three adoption-blocking findings)

2025-12-01. The first real-world coding agent meets cell. The result is the
most information-dense negative result of the spike series.

## Experiment 1: the installer — PASS with one gotcha

`curl -fsSL https://fx.sh/setup.sh | bash` inside cell, scoped egress:

- the adoption loop works exactly as designed: first run scoped to `fx.sh`
  failed with 403, and the evidence named the missing host directly —
  `releases.fx.sh deny-only`. Two hosts total.
- **tarball extraction fails inside userns**: tar as root-in-userns cannot
  chown to unmapped uids (`uid 1001: Invalid argument`). Fix: export
  `TAR_OPTIONS=--no-same-owner` before piping the installer. Any installer
  that extracts as root hits this — belongs in the guide.
- Result: fx binary installed and runs inside the jail.

## Experiment 2: the agent itself — FAIL, and the failure is the finding

fx configured with an OpenRouter custom connection, run as `fx ask` inside
cell proxy mode. Three independent blocks, each a real adoption finding:

### Finding 1: fx validates base_url — https required for non-loopback

`base_url uses https, or http only for localhost, 127.0.0.1, or [::1]`.
The v0.6 injection path needs cooperative plaintext, and fx refuses to
cooperate for remote hosts. python-openai doesn't care; fx does.
**Credential injection is unreachable for https-validating clients** —
UNLESS cell grows the natural complement: a loopback reverse-injection
listener. fx explicitly allows `http://localhost` — the injection endpoint
IS on loopback. The missing piece is a listener that accepts origin-form
requests (the forward proxy answers 405 today), injects, and dials a
configured upstream. No MITM, no cert games — the client cooperates by
pointing at loopback, which https-validating clients already permit.
Filed as a feature proposal.

### Finding 2: fx never reaches the proxy at all

Despite documented `HTTPS_PROXY` support, an `fx ask` run in proxy mode
produced ZERO egress records while displaying `Offline · retrying` in a
loop. Its connectivity determination bypasses the proxy entirely.

### Finding 3: no DNS exists in proxy mode — root cause

`/etc/resolv.conf` does not exist inside the jail, and couldn't work anyway:
the netns has no outbound route, so direct UDP DNS is impossible by design.
Proxy-honoring clients never need in-jail DNS (the proxy resolves), but any
client that resolves directly — even for a connectivity preflight — fails
before the first byte. This is the deepest friction: agents built with
direct-egress assumptions are fundamentally offline in mediated networks,
and they fail with misleading messages ("Offline" — the machine is not
offline; the egress is mediated).

## What this means for adoption

The honest ordering of work for agent-harness adoption:

1. **loopback reverse-injection listener** (new feature, small) — unlocks
   credential injection for https-validating clients, the majority of
   serious agent harnesses
2. **DNS story decision** — either a proxy-mediated DNS shim or loud docs:
   "proxy mode assumes proxy-honoring clients; direct-resolution preflights
   fail misleadingly"
3. the TAR_OPTIONS gotcha goes in the guide regardless

The comparison point: python-based harness pieces (openai SDK) already work
end-to-end (spike llm-streaming). The friction is concentrated in
self-contained native binaries with their own networking opinions.
