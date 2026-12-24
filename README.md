<div align="center">

<h1><picture> <source media="(prefers-color-scheme: dark)" srcset="docs/img/logo-dark.svg"> <img src="docs/img/logo-light.svg" alt="CloakPipe" width="260"></picture></h1>

**Decide what your AI agents can do. Prove what they did.**

The open-source control plane for AI agents.

[![CI](https://github.com/rohansx/cloakpipe/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/rohansx/cloakpipe/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/cloakpipe-cli)](https://crates.io/crates/cloakpipe-cli)
[![License: MIT](https://img.shields.io/github/license/rohansx/cloakpipe)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-cloakpipe.co-0f6)](https://cloakpipe.co/docs)

[Quickstart](#quickstart) · [How it works](docs/GUIDE.md) · [Claude Code, Cursor, Codex](docs/HOSTS.md) · [Docs](https://cloakpipe.co/docs) · [Roadmap](#roadmap)

<a href="https://claude.com/programs/startups"><img src="docs/claude-for-startups.svg" height="32" alt="Part of Claude for Startups by Anthropic"></a>

</div>

---

CloakPipe sits between an agent and its tools and checks every tool call
against rules you write. **Models propose. Rules decide.**

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/gate-dark.svg">
  <img src="docs/img/gate-light.svg" alt="An agent's tool calls pass through CloakPipe: one is allowed, one is held for a human, one is refused. Every decision goes to a signed ledger." width="860">
</picture>
</p>

- **Stop** calls outside the contract: an undeclared tool, a wrong
  recipient, the 51st email this hour.
- **Hold** risky calls until a human approves that exact call.
- **Prove** what happened: every decision is a signed ledger entry that
  verifies offline.

One Rust binary, local SQLite, no account. No model makes the allow
decision.

<p align="center">
  <img src="assets/demo.gif" alt="Terminal recording: four tool calls go through the gate, two are refused, one is held for approval, one is allowed, and the signed ledger verifies offline." width="820">
</p>

## Install

```bash
curl -fsSL https://cloakpipe.co/install.sh | sh
```

Or `cargo install --locked cloakpipe-cli@0.16.0`. Docker and build options
are in [docs/INSTALL.md](docs/INSTALL.md).

## Quickstart

A support agent is tricked into emailing the customer list to an attacker
and calling a tool it was never given. Run its four tool calls through the
gate:

<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/calls-dark.svg">
  <img src="docs/img/calls-light.svg" alt="Four tool calls: one allowed, two refused, one held for approval." width="720">
</picture>
</p>

```bash
git clone --branch v0.16.0 https://github.com/rohansx/cloakpipe && cd cloakpipe
```

<!-- check-docs: run quickstart cwd=examples/support-agent -->
```bash
cd examples/support-agent
export CLOAKPIPE_HOME=$(mktemp -d)

cloakpipe mcp-proxy --upstream "python3 mock_upstream.py" \
  --manifest cloakpipe.manifest.yaml \
  --task-context task-context.json \
  --operations-db "$CLOAKPIPE_HOME/operations.db" < calls.jsonl
```

Two refusals, one approval request, one result. Only the email to the
ticket's customer reached the tool:

<!-- check-docs: expect quickstart -->
```text
…"id":2,"error":…"reason":"scope_mismatch","tool":"send_email"…
…"id":3,"error":…"reason":"undeclared_tool","tool":"export_customers"…
…"id":4,"error":…"reason":"approval_required","tool":"issue_refund"…
upstream received: send_email …"to": "dana@customer.example"}
…"id":1,"result":…
```
<!-- check-docs: absent quickstart "to": "attacker@evil.example" -->
<!-- check-docs: absent quickstart upstream received: export_customers -->
<!-- check-docs: absent quickstart upstream received: issue_refund -->

Every decision is already in a signed ledger. Verify it as an auditor
would:

<!-- check-docs: run quickstart -->
```bash
cloakpipe ledger export --out audit-pack.tar
cloakpipe verify audit-pack.tar
```

<!-- check-docs: expect quickstart -->
```text
entries: 5 (seq 0..4), chain OK, signatures OK
gaps: none
denials: 2, approvals: 1 required, 0 granted, unknown side effects: 0, reconciled: 0
…
result: OK
```

Next: [approve the refund and try shadow mode](examples/support-agent/README.md),
or watch [a real model follow an injection](examples/meta-agent) and get
refused.

## How it works

| | | |
|---|---|---|
| **Declare** | One file, `cloakpipe.manifest.yaml`, lists the tools an agent may call and the shape of every argument. Closed by default. | [Guide](docs/GUIDE.md#declare) |
| **Enforce** | `cloakpipe mcp-proxy` wraps any MCP server over stdio or HTTP. Contract, policy, approvals and budgets are checked in order, and errors fail closed. | [Guide](docs/GUIDE.md#enforce) |
| **Prove** | Every decision is signed, hash-chained and anchored. `cloakpipe verify` checks an audit pack offline. | [Guide](docs/GUIDE.md#prove) |

## Use it with your agent

Make `cloakpipe mcp-proxy` the server command and move the real server
into `--upstream`:

```bash
claude mcp add project-files --scope project -- cloakpipe mcp-proxy \
  --manifest /path/to/cloakpipe.manifest.yaml \
  --upstream "npx -y @modelcontextprotocol/server-filesystem /path/to/project"
```

Cursor, Codex and HTTP setups: [docs/HOSTS.md](docs/HOSTS.md).

## What it is not

- **Not a prompt filter.** It checks the tool call, not the prompt.
- **Not a sandbox.** It cannot stop what never passes through it.
- **Not a hosted service.** Enforcement runs on your machine.

The full list is in the [threat model](docs/THREAT_MODEL.md).

## Documentation

| Topic | Where |
|---|---|
| How the gate works | [GUIDE](docs/GUIDE.md) |
| Claude Code, Cursor, Codex | [HOSTS](docs/HOSTS.md) |
| Manifest and Cedar policy | [MANIFEST](docs/MANIFEST.md) · [POLICY](docs/POLICY.md) |
| Sessions, budgets, HTTP | [SESSIONS](docs/SESSIONS.md) · [HTTP](docs/HTTP.md) |
| Approvals and events | [APPROVALS](docs/APPROVALS.md) · [EVENTS](docs/EVENTS.md) |
| Drafting a contract, attack proof | [INFER](docs/INFER.md) · [DISCOVER](docs/DISCOVER.md) · [AUDIT](docs/AUDIT.md) · [PROVE](docs/PROVE.md) |
| Ledger, anchoring, keys | [ACTION_BOUNDARY](docs/ACTION_BOUNDARY.md) · [ANCHORING](docs/ANCHORING.md) · [KEYS](docs/KEYS.md) |
| Threat model | [THREAT_MODEL](docs/THREAT_MODEL.md) |
| Examples | [support-agent](examples/support-agent) · [meta-agent](examples/meta-agent) · [filesystem](examples/filesystem) · [claude-code-hook](examples/claude-code-hook) |

Guides are at [cloakpipe.co/docs](https://cloakpipe.co/docs).

## Roadmap

Developer preview; formats may change before 1.0. Next: the same rules on
model calls (virtual keys, token and dollar budgets), a server registry,
and a web console. Plan: [cloakpipe.co/docs/roadmap](https://cloakpipe.co/docs/roadmap).
Shipped: [CHANGELOG](CHANGELOG.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately:
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE) © 2026 Rohan Sharma.
