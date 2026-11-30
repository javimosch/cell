# Vision

**One word in front of any command — `cell` — and it runs inside real kernel
isolation. No root, no daemon, no images, no install ritual, no waiting.**

The motivation is the agent era: software now routinely executes commands it
wrote itself, on machines that hold secrets. Every existing answer asks for a
trade — Docker wants a daemon and root-shaped trust, microVMs want KVM and an
image pipeline, sandboxed-cloud products want your workload on their computers.
cell trades nothing: a 41 KB binary that already knows how to build the jail
out of raw kernel primitives, in milliseconds, as the invoking user.

## What cell is

- A **primitive cell**: user/pid/mount/ipc/uts/cgroup/net namespaces assembled
  by one clone dance, a pivot_root onto a fresh tmpfs, a scrubbed environment,
  a seccomp blocklist, cgroup limits, terminal-true signals.
- A **single native binary** written in machin with a static C shim — the same
  architecture runc uses, without the runtime machinery around it.
- **Rootless by design**: unprivileged user namespaces are the whole trick.
  Nothing in cell ever asks for sudo.
- **Honest**: it reports what it actually enforced and warns about what it
  could not. It never claims a boundary it does not have.

## What cell is not

- **Not a Docker or Kubernetes replacement.** No image format, no registry, no
  orchestration, no desire. Those systems solve packaging and scheduling; cell
  solves running one command safely, here, now.
- **Not a hostile-multi-tenant boundary.** The kernel is shared. A payload with
  a working kernel exploit escapes, and the docs say so. MicroVMs exist for
  that threat model; cell is for semi-trusted agents, automation, and
  supply-chain nuisance — the 95% case.
- **Not a product thesis yet.** The Sosie validation track concluded no-go for
  runtime-first products. cell is the evidence asset and substrate that
  survives that verdict: useful as a tool regardless of what the market does.

## Where it points

The isolation primitive is the floor, not the ceiling. The direction is the
evidence and mediation layer that only a runtime this simple can carry:

1. **evidence** — every execution producing a tamper-evident record of what
   ran, what it touched, what it was denied (v0.3);
2. **mediated egress** — network access that terminates in policy outside the
   jail, where credentials can be brokered into connections without ever
   entering the sandbox (v0.4, informed by the machina kvm-net experiments);
3. **composition** — the same cell as a library primitive inside other machin
   tools, not just a CLI.

The measure of success is not adoption of a runtime. It is that "should I run
this command an agent wrote?" stops being a question that requires trust.
