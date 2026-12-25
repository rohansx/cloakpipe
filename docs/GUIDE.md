# How the gate works

CloakPipe sits between an agent and its MCP tool servers and checks every
`tools/call` against rules written before the run. You **declare** what the
agent may do, the gate **enforces** it, and the ledger lets anyone **prove**
what happened. For a first run, see the [quickstart](../README.md#quickstart).

## Declare


One file, `cloakpipe.manifest.yaml`, says which tools the agent may call and
what each call may carry. Anything it does not declare is refused.

<!-- check-docs: excerpt examples/support-agent/cloakpipe.manifest.yaml -->
```yaml
tools:
  send_email:
    args:
      ticket_id: { type: string, one_of_context: ["ticket.id"], required: true }
      to: { type: string, one_of_context: ["ticket.customer_email"], or_pattern: "@ourcompany\\.com$", required: true }
      subject: { type: string, max_len: 200, required: true }
      body: { type: string, max_len: 4000, required: true }
    side_effect: true
    idempotency_key: "{ticket_id}:{sha256(body)}"
  issue_refund:
    args:
      ticket_id: { type: string, one_of_context: ["ticket.id"], required: true }
      amount: { type: integer, min: 0, max: 500, required: true }
    side_effect: true
    approval:
      when: "amount > 100"
      approvers: ["slack:#support-leads"]
      ttl: 15m
```

- **`one_of_context`** binds an argument to the task context your
  orchestrator writes, not to anything the model said.
- **`side_effect` + `idempotency_key`** track a call so a retry never runs
  it twice.
- **`approval`** holds a call until a signed receipt for its exact arguments
  exists.
- An optional [Cedar](https://www.cedarpolicy.com) policy adds rules a
  per-argument contract cannot express, such as rate limits and time windows.

`cloakpipe infer` drafts the manifest from a shadow-mode run of your agent,
so you do not have to write it by hand. Reference:
[docs/MANIFEST.md](MANIFEST.md), [docs/POLICY.md](POLICY.md),
[docs/INFER.md](INFER.md).

Not sure which tools your agents call? `cloakpipe audit` reads the session
files Claude Code and Codex keep on your disk, reports what the agents did,
and exports the calls for `infer`: [docs/AUDIT.md](AUDIT.md).
`cloakpipe discover` lists the MCP servers they are configured with and which
run outside the gate: [docs/DISCOVER.md](DISCOVER.md).

## Enforce


`cloakpipe mcp-proxy --upstream "<server command>" --manifest <file>` runs
the server as a child process and relays JSON-RPC both ways. Every
`tools/call` goes through four stages, in order:

1. **Contract**: the tool is declared, and its arguments are declared, in
   range and bound to the task context.
2. **Cedar**, if the manifest has a policy: no permit or any matching forbid
   refuses the call.
3. **Approval**: the call waits for a signed receipt, made with `cloakpipe
   approve` or fetched from an approval broker.
4. **Operations**: side-effecting calls are recorded before they run.

The first stage that refuses wins, and an error in any stage refuses the
call. A refused call never reaches the tool. `--mode shadow` forwards
everything and records what enforce mode would have decided.

| To | See |
|---|---|
| Serve agents over HTTP, or front an HTTP MCP server | [docs/HTTP.md](HTTP.md) |
| Serve several tasks from one gate, with budgets and a loop breaker | [docs/SESSIONS.md](SESSIONS.md) |
| Stop a running gate | [docs/SESSIONS.md](SESSIONS.md#stopping-a-gate) |
| Cap what an agent may spend on one order or customer | [docs/MANIFEST.md](MANIFEST.md#budget) |
| Put several servers behind one gate and pin their tools | [docs/ACTION_BOUNDARY.md](ACTION_BOUNDARY.md#several-servers-and-tool-pinning) |
| Approve from Slack or a dashboard through a broker | [docs/APPROVALS.md](APPROVALS.md) |
| Get refusals as webhooks, Slack messages or OpenTelemetry spans | [docs/EVENTS.md](EVENTS.md) |

## Prove


- **Decision ledger.** Each decision is a signed (Ed25519), hash-chained
  entry with the tool, a keyed fingerprint of the arguments (never the
  values), the decision and the manifest digest. It is written before the
  call is forwarded.
- **Anchoring.** Entries are sealed into epochs and anchored with an
  RFC 3161 timestamp authority and Sigstore Rekor, so history cannot be
  rewritten later without it showing.
- **Offline verification.** `cloakpipe verify audit-pack.tar` checks the
  chain, every signature and every anchor with no network and no trust in
  the operator.
- **Attack proof.** `cloakpipe prove` runs your live agent through an attack
  pack, first in shadow mode and then enforced, and reports which attacks
  reached the tools and which were refused.

Details: [docs/ANCHORING.md](ANCHORING.md),
[docs/KEYS.md](KEYS.md), [docs/PROVE.md](PROVE.md).
