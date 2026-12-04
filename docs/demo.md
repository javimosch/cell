---
title: the receipts demo
nav_order: 3
---

# The zero-key demo — receipts, not claims

Every agent-security tool *claims* isolation. cell generates **receipts** you
can re-run yourself. One script:

```sh
git clone https://github.com/javimosch/cell && cd cell
sh demo/zero-key-pr-loop.sh
```

It performs the actual differentiator end to end — no mocks, no canned output:

```
== 1. the operator holds the token. the jail policy injects it for exactly one host.
   policy: --net proxy --egress-only api.github.com:443 --credential api.github.com:Authorization="Bearer env:GH_TOKEN"

== 2. inside the jail: is the token in the environment?
   GH_TOKEN in jail env: [<absent>]
   ls: cannot access '/run/secrets': No such file or directory

== 3. the same jailed command authenticates to the GitHub API:
   authenticated as: you — the API saw the token, the payload never did

== 4. anything beyond the one declared host fails closed

== 5. the evidence is a hash-chained receipt, verifiable by anyone:
   chain verification: OK — N lines, N chained
   head: 52472cfa…  <- anchor this off-host and history becomes tamper-proof
```

## Why this is the whole argument

Every week another agent wipes a disk, exfiltrates a key, or mails the wrong
person. The industry answers are heavier runtimes, cloud sandboxes, or
trusting the model harder. cell's answer is older and smaller: the kernel
already knows how to say no — the missing piece was making it **one word**
and proving it afterwards.

The proof is the product. Step 2 isn't a claim about isolation; it's the
payload itself reporting the token is absent. Step 3 isn't a claim about
brokerage; it's GitHub answering an authenticated request from a process
that never held a credential. Step 5 isn't a claim about evidence; it's a
hash chain you can recompute in ten lines of Python — and any surgical edit
anywhere in history breaks verification at exactly that line.

## Try the adversarial version yourself

```sh
# tamper with your own receipt, then verify:
sed -i 's/api.github.com/api.githul.com/' ~/.local/state/cell/audit.jsonl
cell audit --verify     # ok:false, first_bad_line: exactly where you edited
```

The honest boundary, stated on the tin: the chain stops anyone who can't
rewrite the whole file. Against the host operator, the answer is anchoring —
copy the `head` hash anywhere off-host and rewriting history becomes
detectable too. Tamper-evidence, then tamper-proofness, in one line each.

## Then make it the sandbox your agent already has

Agents don't choose their sandbox; harnesses do. The
[harness kit](harness.html) is one settings.json block for Claude Code —
every Bash tool call lands in a jail with this same evidence chain. That is
what "should I run this command?" stopping to require trust looks like in
practice.
