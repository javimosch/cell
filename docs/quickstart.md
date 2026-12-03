---
layout: default
title: Quickstart
nav_order: 1
permalink: /quickstart
---

# Quickstart

From zero to a jailed command in about two minutes.

## 1. Install the binary

One static binary, no runtime dependencies:

```sh
curl -sL https://github.com/javimosch/cell/releases/latest/download/cell-linux-x86_64 \
  -o ~/.local/bin/cell && chmod +x ~/.local/bin/cell
# verify against the published checksum
curl -sL https://github.com/javimosch/cell/releases/latest/download/cell-sha256.txt
sha256sum ~/.local/bin/cell
```

No root, no daemon, no container runtime, no image to pull. The binary is
the whole product. (Building from source instead: clone the repo, install
machin ≥ 0.149, `./build.sh`.)

## 1b. Check the host can jail

```sh
cell doctor
```

One JSON object: if this host can't create user namespaces — default docker,
unprivileged LXC, a sysctl disable — the verdict says exactly why and the
`fix` field says exactly what to change.

## 2. Jail something

```sh
./build/cell run -- echo hello from inside
```

What just happened: the command ran as root inside a fresh kernel isolation
boundary — own process tree, own filesystem view, own loopback-only network —
assembled and torn down in about **4 milliseconds**. Outside, you never left
your user account.

## 3. Give it work to do

```sh
# mount a project read-write, work in it
./build/cell run --bind ~/project:/work:rw --workdir /work -- make

# keep the project's .git read-only while the tree stays writable
./build/cell run --bind ~/project:/work:rw --bind ~/project/.git:/work/.git:ro -- make

# pass one environment variable in, scrub everything else
./build/cell run --env API_KEY -- python3 agent.py
```

## 4. Network, when you actually need it

Default is no network at all. When a payload legitimately needs egress:

```sh
# mediated egress: only through the policy-enforcing proxy, evidence logged
./build/cell run --net proxy -- curl -s https://example.com

# restrict to one host
./build/cell run --net proxy --egress-only github.com -- curl -s https://github.com
```

Every connection decision lands in the audit log as JSON evidence.
Bare host entries cover web ports 80/443; write `host:port` for exact ports
or `host:*` for any port.

And when the payload needs a credential, don't pass it in — inject it:

```sh
# the key is read once host-side and never exists inside the jail
cell run --net proxy --egress-only api.github.com \
       --credential "api.github.com:Authorization=Bearer env:GH_TOKEN" \
       -- python3 sync.py
```

## 5. Prove it to yourself

```sh
./tests/threat.sh    # 100+ containment checks, must print fail=0
```

The harness doesn't test that features work — it attacks the jail and checks
the attacks fail: reading host secrets, escaping the filesystem, escaping the
network, fork-bombing past the resource caps, leaking environment variables.

Next: [usage reference]({{ site.baseurl }}/usage) for every flag, or the
[security model]({{ site.baseurl }}/security-model) for what cell does and does not promise.
