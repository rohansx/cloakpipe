# Action boundary

The MCP tool gate (`cloakpipe mcp-proxy --manifest release.yaml`) decides
whether the agent's release may call a tool: only the tools the release
declares pass. The action boundary narrows that to whether **this exact
call** may run. The model proposes a call; CloakPipe decides using only
trusted inputs (the release, its tool contracts, and a task context written
by the orchestrator). Nothing the agent sends can change those inputs.

The gate needs no certification: the release only has to declare its tools
and bind its contracts (code, prompt, model and runtime pins are optional).
A complete example, with a prompt-injected `send_email` refused, is in
[`examples/support-agent/`](../examples/support-agent).

The files under [`examples/action-boundary/`](../examples/action-boundary)
are loaded by the test suite, so they stay in step with the code.

> **Format note.** The contract examples below use the legacy two-file
> format (an AgentRelease plus a ToolContract with `bindTo`,
> `requiresApproval` and `sideEffect`), which is still accepted for one
> release. New manifests use the single file `cloakpipe.manifest.yaml`,
> where the same rules are written inline (`one_of_context`, `approval`,
> `side_effect`): see [MANIFEST.md](MANIFEST.md). Approval receipts,
> operations and the decision ledger work the same way with either format.

## Tool contracts

A tool contract lists, for each tool it covers, the arguments a call may carry
and what each may hold.
[`crm-tools.contract.yaml`](../examples/action-boundary/crm-tools.contract.yaml):

```yaml
apiVersion: cloakpipe.co/v1alpha1
kind: ToolContract
metadata:
  name: crm-tools
spec:
  tools:
    crm.patch:
      sideEffect: true          # track operation outcomes
      requiresApproval: true    # needs a signed approval receipt
      arguments:                # closed by default: unknown argument -> denial
        tenant: { bindTo: task.tenant }
        record: { bindTo: task.record }
        patch:
          type: object
          minProperties: 1
          additionalProperties: false
          properties:
            stage: { enum: [qualified, review] }
            note:  { type: string, maxLength: 280 }
      required: [tenant, record, patch]
```

JSON schema: [`schemas/tool-contract.schema.json`](../schemas/tool-contract.schema.json).

### Constraint language

A small, deterministic subset of JSON Schema, implemented in CloakPipe:

| Keyword | Meaning |
| --- | --- |
| `type` | `string`, `integer`, `number`, `boolean`, `object`, `array` or `null` (one type) |
| `enum`, `const` | JSON equality |
| `minLength`, `maxLength` | counted in Unicode scalar values |
| `pattern` | `regex` crate syntax, matched against the **whole** string |
| `minimum`, `maximum` | inclusive; exact for integers |
| `properties`, `required` | nested object members |
| `additionalProperties` | `true` or `false`; **default `false`** |
| `minProperties`, `maxProperties`, `items`, `minItems`, `maxItems` | as in JSON Schema |
| `bindTo: task.<key>` | the value must equal the task context's value at `<key>` (dots reach nested keys) |

A tool's `arguments` are closed: a call may carry only the arguments listed.
The reader fails closed: an unknown keyword, a duplicate key (in JSON too), a
constraint that restricts nothing (`{}`), keywords of another type (a
`maxLength` next to `type: integer`), an empty `enum`, an uncompilable
`pattern` or a `required` name that is not declared is a parse error. A
keyword only accepts values of its own type: `maxLength: 3` rejects the
number `5`.

### Binding a contract to a release

The contract digest is

```
SHA-256( "cloakpipe.co/tool-contract/v1" || "\n" || JCS(contract) )
```

over the RFC 8785 encoding of the document as written (YAML and JSON
spellings of one document share a digest; no Unicode normalisation is
applied, so contracts that behave differently never share one). The release
binds it in `spec.policies`:

```yaml
policies:
  - ref: policy:tool-contract/crm-tools@sha256:27dfd9d14c9344b6c4364a22a159276f0aa4af6b3adc4b4e995828437cac9a2b
```

([`release.yaml`](../examples/action-boundary/release.yaml)). The contract is
therefore part of the release hash, and so of every certification about it,
with no change to the manifest schema. The `tool-contract/` name prefix marks
the entry as a contract binding, so the gate can tell which policies it must
be given. The proxy prints the reference to use when it refuses a contract
the release does not bind.

### The task context

The orchestrator that starts the agent writes the task context, a JSON object
such as [`task-context.json`](../examples/action-boundary/task-context.json):

```json
{"taskId": "t-981", "tenant": "demo-co", "record": "lead-42"}
```

It reaches the gate only through `--task-context <file>` (or
`CLOAKPIPE_TASK_CONTEXT=<file>`). It is never read from MCP messages:
`_meta`, arguments and everything else the agent sends cannot change it.

### Running the gate with contracts

```bash
cloakpipe mcp-proxy --upstream "npx -y @acme/crm-mcp" \
  --manifest release.yaml \
  --tool-contract crm-tools.contract.yaml --task-context task-context.json
```

The proxy refuses to start (exit 2) when a supplied contract is not bound by
the release, when the release binds a contract that was not supplied, when
two contracts cover one tool, or when the flags are given without
`--manifest`. An unreadable contract or a task context that is not a JSON
object is invalid input (exit 1).

For each `tools/call` to a tool a contract covers, after the release checks
(declared tool, certification), the gate validates the **raw** arguments, as
the agent sent them (before the opt-in `--transform pii` masks anything). Declared tools that no contract
covers behave as before. Refusals use the usual JSON-RPC error `-32001`:

```json
{"jsonrpc":"2.0","id":4,"error":{"code":-32001,"message":"tool call refused by CloakPipe: argument_invalid",
 "data":{"reason":"argument_invalid","path":"/patch/stage","tool":"crm.patch","release":"sha256:…"}}}
```

| Reason | When | `path` |
| --- | --- | --- |
| `argument_missing` | a required argument is absent | the missing argument |
| `undeclared_argument` | an argument the contract does not list | the object holding it (none at the top level); the name is never echoed |
| `argument_invalid` | a value breaks its constraint, or the arguments are not an object | the contract path |
| `scope_mismatch` | a `bindTo` value differs from the task context | the argument |
| `task_context_missing` | a `bindTo` needs a task context, or a key it does not have | the argument |
| `approval_required` | the tool has `requiresApproval: true` and there is no receipt for this exact call | — |
| `approval_invalid` | the receipt is malformed, not signed by a trusted approver, or for another release, tool, task or call | — |
| `approval_expired` | the receipt's `notAfter` has passed | — |
| `contract_missing` | the release binds a contract the gate was not given (library use only; the CLI refuses to start) | — |

Checks run in a fixed order whatever the order of the arguments: unknown
arguments, then missing ones, then each declared argument by name.

The ledger stays PII-free: the refusal's [decision entry](#the-decision-ledger)
carries `reason` and, where one applies, `path` (the contract path). Paths
are built from the contract, never from the call, and never include a
value. `--mode shadow` forwards the call and records the same `decision`,
`reason` and `path` with `mode: shadow` and `forwarded: true`.

## Approval receipts

A contract tool with `requiresApproval: true` runs only with a signed approval
receipt for **this exact call**. A person (or a system acting for one) approves
the call out of band; the gate checks the receipt offline.

### The call fingerprint

A receipt is about one call, identified by its fingerprint:

```
SHA-256( "cloakpipe.co/tool-call/v1" || "\n" ||
         JCS({"release": "sha256:<release hash>", "tool": "<name>", "arguments": <raw arguments>}) )
```

The arguments are the raw ones, exactly as the agent sends them (key order
and whitespace do not matter, but every value does; no Unicode
normalisation). Any change to the arguments is a different call, which has no
receipt. Print it with:

```bash
cloakpipe action fingerprint --manifest release.yaml --tool crm.patch --args call.json
# sha256:5b0c…
```

The fingerprint is a plain hash of the arguments, so low-entropy values could
be recovered from it by brute force. It names receipt files and stays with the
operator; it is never written to the ledger. With an approval broker
(`mcp-proxy --approvals-url`), the broker gets it too, with the values the
manifest's `approval.show` lists, and hands back receipts the gate verifies
before writing them ([APPROVALS.md](APPROVALS.md)).

### Signing a receipt

Approver keys are ordinary CloakPipe signing keys (`cloakpipe release keygen
--out approver.json`).

```bash
cloakpipe approve --manifest release.yaml --tool crm.patch --args call.json \
  --task-context task-context.json --key approver.json \
  [--expires 15m] [--operation-id <id>] --out approvals/
```

This writes `approvals/<fingerprint hex>.approval.json` and prints the
receipt path, the fingerprint, the receipt digest (`sha256` of the file
bytes), the operation id, the approver and `notAfter`. `--expires` takes
`<n>s`, `<n>m`, `<n>h` or `<n>d` (default `15m`). `--operation-id` defaults
to a fresh UUID v4; an explicit one is 1 to 128 ASCII letters, digits, `-`,
`_`, `.` or `:`, and must not contain (in any case) `aadhaar`, `pan`,
`ifsc`, `gstin`, `ssn`, `phone` or `email`: the operation id is recorded in
the ledger, so it must not read as personal data. The tool must be declared by the release, the arguments must
be JSON without duplicate keys, and the task context must carry a string
`taskId`.

The receipt is a DSSE envelope (`payloadType`
`application/vnd.in-toto+json`, Ed25519, the same envelope as a
certification) around an in-toto Statement:

```json
{ "_type": "https://in-toto.io/Statement/v1",
  "subject": [{ "name": "tool-call:crm.patch", "digest": { "sha256": "<fingerprint hex>" } }],
  "predicateType": "https://cloakpipe.co/attestations/approval/v1alpha1",
  "predicate": { "release": "sha256:…", "tool": "crm.patch", "taskId": "t-981",
                 "operationId": "2b0f8f9e-…", "approver": "ed25519:…",
                 "approvedAt": "2026-10-11T11:55:00Z", "notAfter": "2026-10-11T12:10:00Z" } }
```

`approver` is the keyid of the signing key.

When the manifest asks for [several approvers](MANIFEST.md#several-approvers),
each runs `cloakpipe approve` with their own key. The receipts go to
`approvals/<fingerprint hex>.<16 hex of the key id>.approval.json`, one per
approver, and must name the same operation: `approve` joins the latest round
of receipts in `--out` while it is open. Once `count` approvers have signed
it (the call may have run), or one of its receipts has expired, the next
approval starts a new round, which needs `count` approvals of its own.
Approvers who do not share that directory agree on an id and pass it with
`--operation-id`. A key the manifest's `from` does not list is refused.

`approve` sees only the receipts in `--out`. It cannot tell whether a call
ran, nor see a receipt that was deleted or is on another machine, so it may
join a round one of whose receipts is gone. `--operation-id` is taken as
given: never reuse the id of an earlier round, because its unexpired
receipts count again.

### Running the gate with approvals

```bash
cloakpipe mcp-proxy --upstream "npx -y @acme/crm-mcp" \
  --manifest release.yaml \
  --tool-contract crm-tools.contract.yaml --task-context task-context.json \
  --approvals approvals/ --approver-key approver.pub.json
```

`--approver-key` is repeatable and takes a key file (the public part is
enough). `--approvals` and `--approver-key` must be given together, and the
directory must exist; otherwise the proxy refuses to start (exit 2). Without
them every call to an approval-gated tool is refused as `approval_required`.

For such a call, after the contract checks pass (an approval never widens the
contract), the gate computes the fingerprint, reads
`<fingerprint hex>.approval.json` and accepts it only if:

- a signature verifies under a trusted approver key with a matching keyid,
  and `approver` is that keyid;
- the subject digest is the recomputed fingerprint, and `release`, `tool` and
  `taskId` equal the gate's release, the called tool and the task context's
  `taskId`;
- `operationId` is a valid operation id, both times are RFC 3339 and
  `notAfter` is after `approvedAt`;
- `approvedAt` is no more than 60 seconds ahead of the gate's clock (the same
  allowance as `cloakpipe anchor --clock-skew-secs`), and `notAfter` has not
  passed.

No file means `approval_required`. A file that fails any check is
`approval_invalid`, except a receipt whose only fault is a passed `notAfter`,
which is `approval_expired`. A task context with no `taskId` cannot match any
receipt: `task_context_missing`.

For a call that needs several approvers, the gate reads each eligible key's
file and the plain one, checks every receipt as above, and counts the
different keys among those that verify and share one `operationId`. Fewer
than `count` is `approval_required`, or `approval_invalid` if a receipt there
does not verify. An expired receipt only does not count. A denial holds over
any number of approvals.

### What the ledger records

On an approved call, the decision entry carries
`approval: "sha256:<hex of the receipt file bytes>"` and
`operation_id: <the receipt's operationId>`. The receipt itself stays with the
operator: an auditor holding it hashes the file and finds the entry. When
several approvers signed, `approvals` lists every receipt's digest and
`approval` is the first. The
ledger never holds the arguments or their raw fingerprint (only the keyed
`args_fingerprint`, see [below](#the-decision-ledger)). A call refused for
want of a receipt is recorded with `decision: require_approval`.

A receipt is not single-use: the same approved call can run again until
`notAfter`. Replays of one operation are handled by operation tracking
(`sideEffect: true`, [below](#operations-identity-and-outcome-states)),
keyed on the receipt's `operationId`.

## Operations: identity and outcome states

A contract tool with `sideEffect: true` changes something outside the agent
(a CRM record, a payment, an email). Tools fail in the middle: the effect can
land and the reply be lost. A naive retry then does it twice. With
`sideEffect: true`, every call is an **operation** the gate tracks in a
durable store, so a call whose outcome is unknown is never re-run silently.

### The operations store

```bash
cloakpipe mcp-proxy --upstream "npx -y @acme/crm-mcp" \
  --manifest release.yaml \
  --tool-contract crm-tools.contract.yaml --task-context task-context.json \
  --approvals approvals/ --approver-key approver.pub.json \
  --operations-db operations.db
```

`--operations-db <path>` (or `CLOAKPIPE_OPERATIONS_DB=<path>`) is a SQLite
file the operator owns:

```sql
operations(operation_id TEXT PRIMARY KEY, tool TEXT, call_digest BLOB,
           state TEXT, result TEXT, updated_at TEXT, result_masked INTEGER)
operation_id_key(id INTEGER PRIMARY KEY, key BLOB)  -- one row
```

`call_digest` is the call fingerprint and `result` the tool's result as it
left the tool (before rehydration). `result_masked` is 1 when the proxy ran
with `--transform pii`, so the stored result holds pseudonym tokens. `operation_id_key` holds 32
bytes from the operating system's CSPRNG, made when the database is created
(a key already stored is kept): the key for derived operation ids. All
three are local operator state and never go into the ledger.

So `operations.result` keeps a local copy of each completed side-effecting
call's upstream result. By default it is the tool's raw output. Under
`--transform pii` it is masked (PII the detector found is pseudonymized),
but it is still the tool's output, and with the vault it can be rehydrated;
a retry replays it rehydrated, so a proxy without `--transform pii` refuses
to start on a database that holds masked results (including every result
stored by 0.11, which always masked): start it with `--transform pii` and
the same vault, or use a new `--operations-db`. Protect the database like the vault: on unix a
new operations database (and its `<db>.lock`) is created with mode `0600`;
keep it that way (`chmod 600` an existing one, which CloakPipe leaves as it
finds it) and off shared or synced storage. Set a retention policy too: a
`done` row's result is only needed to replay a retry of that call, so rows
past your retry horizon can be deleted while no proxy runs (`DELETE FROM
operations WHERE state = 'done' AND updated_at < '…'`); a later retry of a
deleted call runs again.

The proxy refuses to start (exit 2) when a supplied contract has a
`sideEffect: true` tool and no operations database is given. One proxy per
database: a running proxy holds an exclusive OS lock on `<db>.lock` beside
the database for as long as it runs, and a second proxy on the same
database refuses to start (exit 2) instead of marking the first one's live
`in_flight` operations `unknown`. `cloakpipe operations list` and
`reconcile` take no lock and work while a proxy runs.

### Operation ids

The model never supplies the operation id. It is the approval receipt's
`operationId` when the tool requires approval; otherwise it is derived from
the task and the call:

```
op- + first 32 hex of HMAC-SHA256(key, "cloakpipe.co/operation/v1" + "\n" + taskId + "\n" + fingerprint hex)
```

where `key` is the operations database's `operation_id_key`. So the same
call in the same task is the same operation (for that database). The id goes
into the ledger beside the release hash, and task ids are guessable: keying
it means a ledger holder cannot test guesses of the arguments (a phone
number, say) against it, as they could against a plain hash. A side-effecting call
needs the task context's `taskId` (`task_context_missing` without it) and a
JSON-RPC request id (a notification is refused as `request_id_missing`,
because its outcome could never be settled).

### States

| State | Meaning | A retry of the same call |
| --- | --- | --- |
| `in_flight` | forwarded, no reply yet | refused: `reconcile_before_retry` |
| `done` | the tool answered with a result | not forwarded: the stored result is replayed |
| `failed` | the tool answered with `isError: true` or a JSON-RPC error | runs again |
| `unknown` | the tool went away before answering: the effect may or may not have happened | refused: `reconcile_before_retry` |
| `not_applied` | an operator found it did not happen | runs again |

Before forwarding, the gate decides in one `BEGIN IMMEDIATE` transaction:

- no row: insert it as `in_flight` and forward;
- a row for a different call (another fingerprint or tool) under the same
  operation id: refuse with `operation_conflict` (`-32001`);
- `done`: do not forward. Answer with the stored result, rehydrated as a live
  reply would be, marked `"_meta": {"cloakpipe": {"replayed": true,
  "operationId": "…"}}`. An operation reconciled as done has no stored
  result: the answer says it already completed;
- `in_flight` or `unknown`: refuse with `reconcile_before_retry` and
  JSON-RPC error code `-32002`:

  ```json
  {"jsonrpc":"2.0","id":2,"error":{"code":-32002,"message":"tool call refused by CloakPipe: reconcile_before_retry",
   "data":{"reason":"reconcile_before_retry","operationId":"op-3c6d…","tool":"crm.patch","release":"sha256:…"}}}
  ```

- `failed` or `not_applied`: set it back to `in_flight` and forward.

The JSON-RPC request id maps the reply to its operation: a `result` without
`isError: true` settles it `done` (the result is stored); `isError: true` or a
JSON-RPC `error` settles it `failed`. A reply to an operation that is no
longer `in_flight` (an operator reconciled it meanwhile) changes nothing and
records no outcome. When the upstream exits or its pipe
breaks with operations still `in_flight`, they become `unknown` and each
waiting request gets a `-32002` error with reason `operation_unknown` and its
`operationId`. An operation an operator already reconciled is left as it is
(no `unknown` outcome entry), and its waiting request still gets a `-32002` error,
with reason `operation_reconciled`, its `operationId` and the reconciled
`state` (`done` or `not_applied`): a request is never left unanswered. When a proxy starts, any row a previous process left
`in_flight` (it crashed) becomes `unknown`. Operation tracking also applies
in shadow mode, including to a call that fails the gate and is forwarded
anyway (its id is a verifying receipt's `operationId`, else the derived id):
it is not a release rule.

A session can also be refused as a whole: `session_invalid`,
`budget_exceeded` and `loop_detected` ([SESSIONS.md](SESSIONS.md)). A stopped
gate refuses every call as `emergency_stop`
([SESSIONS.md](SESSIONS.md#stopping-a-gate)).

Other refusals: `request_id_in_use` and `operations_unavailable` (the store
cannot be read or written; fail closed). `request_id_in_use` refuses a
side-effecting call reusing the request id of any agent request still
waiting for its reply, and any agent request (whatever its method) reusing
the request id of a side-effecting call in flight: a reply must map to one
request only. Only a reply settles an operation: a message from the tool
server that carries a `method` (its own request, such as `roots/list` or
`ping`) or has neither `result` nor `error` never does, whatever its id.

### Reconciling

MCP has no standard way to ask a tool whether a call it never answered took
effect, so reconciliation is an explicit operator step: check the system of
record, then settle the operation.

```bash
cloakpipe operations list --state unknown --operations-db operations.db
# [ { "operationId": "op-3c6d…", "tool": "crm.patch", "state": "unknown", "updatedAt": "…" } ]

cloakpipe operations reconcile op-3c6d… --outcome done \
  --operations-db operations.db --ledger-db ledger.db --manifest release.yaml
```

`list` prints ids, tools, states and times only, never the call digest or
the stored result. `reconcile` takes `--outcome done` (it took effect; a retry
replays) or `--outcome not-applied` (it did not; a retry runs). It refuses
(exit 1) unless the operation is `unknown` or `in_flight`, and it refuses
an `in_flight` one (exit 1, with a warning) unless `--force` is given: a
running proxy may still receive that call's reply, and a verdict given now
can contradict what the tool actually did. Use `--force` only once no proxy
can still answer the call (it has stopped, or the system of record is
final). An `unknown` operation needs no flag. It records a `reconcile`
decision entry in the same transaction (in the default ledger, or
`--ledger-db` / `CLOAKPIPE_LEDGER_DB`, signed with the gate signing key),
bound to the release given by `--manifest`; if the entry cannot be written,
nothing changes (exit 2). `--no-ledger` skips the record, with a warning.
Neither command creates a missing operations database (exit 2).

### What the ledger records

Each is a [decision entry](#the-decision-ledger) naming the `operation_id`:

| `event` | Fields |
| --- | --- |
| `call` (forwarded) | `decision: allow`, `forwarded: true` (and `approval` for an approved call) |
| `call` (refused) | `decision: deny`, `reason` (`operation_conflict`, `reconcile_before_retry`, …) |
| `outcome` (reply) | `outcome: committed` (`done`) or `failed` |
| `replay` | `outcome: committed`, `forwarded: false`: answered from the store |
| `outcome` (exit or start-up sweep) | `outcome: unknown` |
| `reconcile` | `reason: reconciled`, `outcome: committed` (`done`) or `failed` (`not_applied`) |

The ledger never holds arguments, results or raw fingerprints.

## Several servers and tool pinning

Since v0.13.0.

### One gate in front of several servers

`--server NAME=COMMAND` (repeatable) adds an upstream server. `--upstream`
is still accepted and is the server named `default`.

```bash
cloakpipe mcp-proxy --manifest cloakpipe.manifest.yaml \
  --server 'mail=npx -y @acme/mail-mcp' \
  --server 'files=npx -y @modelcontextprotocol/server-filesystem /srv/docs'
```

With more than one server, the gate is the MCP client of each one:

- **Start-up.** At start-up it initializes every server itself, as client
  `cloakpipe-gate` with no client capabilities. It then lists each server's
  tools, following `nextCursor` to the last page. A server that does not
  start, or does not answer within 30 s, stops the gate.
- **What it answers itself.** It answers the agent's `initialize` (as
  server `cloakpipe-gate`) and `ping`. The agent's `notifications/initialized`
  goes no further.
- **`tools/list`.** It lists every server again (every page) and answers
  with one merged list, in server order. The agent never gets a cursor.
- **`tools/call`.** Each call goes to the server that lists the tool. The
  gate sends it under a request id of its own, and the reply comes back to
  the agent under the agent's id. All gate stages, the ledger and events
  work exactly as with one server.
- **Collisions.** A tool name that two servers list stops the gate at
  start-up. The exception is a tool the manifest declares per server, as
  `<server>__<tool>` (for example `mail__search` and `files__search`). Each
  copy is then listed and called under that name, and the gate calls it by
  its own name on its server. A copy the manifest does not declare is
  refused as `undeclared_tool`. Server names use letters, digits, `-` and
  `_`, and may not contain `__`.
- **Other requests** (`resources/*`, `prompts/*`, `completion/complete`,
  `logging/setLevel`, ...) go to the server named `default` (`--upstream`),
  or to the only server when there is one. Otherwise they are refused with
  JSON-RPC error `-32601`. Other notifications from the agent go to every
  server. `notifications/cancelled` goes to the server handling the
  request.
- **Requests from a server** (sampling, roots, elicitation) are refused
  with `-32601`, since the gate declared no client capabilities. Notifications
  from a server are relayed to the agent.
- **A server that exits.** The agent requests waiting on it are answered
  with error `-32003`, reason `upstream_unavailable`, and later calls to it
  get the same answer. A side-effecting call it left in flight is recorded
  as `unknown` when the gate stops, as with one server.

### Pinning tool definitions

The model reads tool descriptions as instructions. A server can change a
description or a schema after you reviewed it (tool poisoning, or a "rug
pull"), and that changes what the agent does without any change to your
manifest. A tools lock pins each definition as it was when you reviewed it:

```bash
cloakpipe tools pin --manifest cloakpipe.manifest.yaml \
  --server 'mail=npx -y @acme/mail-mcp' --server 'files=...'   # writes cloakpipe.tools.lock
cloakpipe mcp-proxy --manifest cloakpipe.manifest.yaml \
  --server 'mail=...' --server 'files=...' --tools-lock cloakpipe.tools.lock
```

The lock file looks like this:

```json
{
  "schema": "cloakpipe.tools-lock/v1",
  "digest": "sha256:…",
  "servers": { "mail": { "send": "sha256:…", "search": "sha256:…" }, "files": { "read": "sha256:…" } }
}
```

- **What is hashed.** A tool's hash is SHA-256 over the RFC 8785 (JCS)
  canonical JSON of its `name`, `description`, `inputSchema` and
  `annotations`, counting only the members it has. Other members, such as
  `title` and `_meta`, are not pinned.
- **The lock digest.** `digest` is SHA-256 over the canonical JSON of
  `{"schema", "servers"}`. A lock whose digest does not match its content
  was edited, and `mcp-proxy` refuses to start on it (exit 2). To change
  it, pin again.
- **`tools pin`** starts the servers, lists their tools and writes the lock
  (`--out`, default `cloakpipe.tools.lock`). With `--manifest`, it refuses
  (exit 1) a tool name collision the manifest does not resolve.
- **`tools diff --lock cloakpipe.tools.lock`** compares the lock with what
  the servers list now (`--upstream` / `--server`), or with another lock
  (`--against new.lock`). It prints each tool as `added`, `removed` or
  `changed` with its hashes, and exits 1 when anything changed (0 when
  nothing did). Review the change, then pin again.

With `--tools-lock`, a tool whose definition does not match its pin is
hidden from the agent's `tools/list`, and every call to it is refused as
`tool_drift` (JSON-RPC error `-32001`). This also applies to a tool the lock
does not pin at all. Each refusal is recorded in the decision ledger like
any other. `--tools-lock` also works with a single `--upstream`, which the
lock names `default`, and then the gate initializes that server itself too.

Without a lock, the first definition the gate sees for each tool in a
session is its baseline. With several servers, that is the start-up
listing. With a plain `--upstream`, it is the first `tools/list` reply. If a
server later lists a tool differently, for example after
`notifications/tools/list_changed` (on which the gate lists that server
again at once), the tool is hidden and refused as `tool_drift`.

A drifted tool stays refused until the gate restarts, even if the server
changes it back. It is refused in shadow mode too, and without a manifest
too: drift is about the server, not a release rule under trial.

Each drifted tool raises a `tool.drift` event when the gate finds it (no
ledger entry), and again with each refused call (with its ledger entry).
The event names the server, and its fingerprint's tool component is
`<server>/<tool>`, so the two events share one fingerprint. They are
delivered like every other event (webhooks, OpenTelemetry, the events log:
[EVENTS.md](EVENTS.md)).

## The decision ledger

Every decision the gate makes is one entry in the decision ledger, a record
kind of its own (`cloakpipe.decision/v1`) in the ledger database. The legacy
PII hop records of `--transform pii` sit in another table of the same file
and are still read. An entry is one flat JSON object:

```json
{"kind":"cloakpipe.decision/v1","seq":4,"ts":"2026-10-27T09:14:03Z","event":"call",
 "release":"sha256:…","tool":"send_email","args_fingerprint":"hmac-sha256:…",
 "decision":"deny","reason":"scope_mismatch","path":"/to",
 "policy_version":"sha256:…","policy_digest":null,"mode":"enforce","task_id":"t-981",
 "operation_id":null,"approval":null,"outcome":null,"forwarded":false,
 "signer":"ed25519:…","prev_hash":"…","entry_hash":"…","sig":"…"}
```

- `event`: `call` (a `tools/call`, or a message refused unread, with
  `tool: null`), `replay`, `outcome` or `reconcile`; or `session.open`,
  `session.update` or `session.close` ([SESSIONS.md](SESSIONS.md)).
- `decision`: `allow`, `deny` or `require_approval`; `reason` is the denial
  code, or `ok`.
- `policy_version` is the manifest digest; `policy_digest` is the sha256 of
  the manifest's Cedar policy file (`policy:`), or null when it has none.
- `args_fingerprint` is the call fingerprint keyed with HMAC-SHA256 under a
  key derived from the gate signing key. The raw fingerprint is a plain hash
  of the arguments, so a low-entropy value could be guessed from it; keyed,
  only the key holder can link an entry to a call.
- `mode`: `enforce`, or `shadow`, where the decision is what enforce mode
  would have done; `forwarded` says whether the call reached the tool.
- `tools_lock`: the digest of the tools lock the gate ran with
  (`--tools-lock`). It is present only then, so an entry without it hashes
  exactly as entries written before this member existed.
- `session`: the session, for a gate that has them ([SESSIONS.md](SESSIONS.md)):
  its `id`, and on a `session.*` event what it was opened with. Absent
  otherwise, like `tools_lock`.
- `entry_hash` is SHA-256 of `cloakpipe.decision.v1`, a newline, and the
  entry without `entry_hash` and `sig` as JSON with sorted keys and no
  whitespace. `prev_hash` chains it to the previous entry (64 zeros for
  `seq` 0). `sig` is Ed25519 over the 32 bytes of `entry_hash` by the gate
  signing key `signer` names.

An entry is written **before** its call is forwarded or answered. If it
cannot be written, the call is refused with reason `fail_closed` and never
reaches the tool, in shadow mode too. A gate that cannot record the
start-up sweep does not start.

`mcp-proxy` writes the ledger by default to `$CLOAKPIPE_HOME/ledger.db`
(`CLOAKPIPE_HOME` defaults to `~/.cloakpipe`); `--ledger-db` or
`CLOAKPIPE_LEDGER_DB` chooses another file, and `--no-ledger` opts out with
a warning. The signing key is `--signing-key <file>` or
`CLOAKPIPE_SIGNING_KEY` (a `cloakpipe release keygen` file); without one
the gate uses `$CLOAKPIPE_HOME/gate.key`, creating it (owner-only) on first
use and printing its public key once on stderr.

Auditors verify the entries offline with the public key alone:

```bash
cloakpipe ledger entries > entries.jsonl            # or --ledger-db ledger.db
cloakpipe ledger public-key                         # the gate key's keyid and public key
cloakpipe-verify decisions entries.jsonl --key <public key hex or key file>
# OK  entries=… seq=0..… chain OK, signatures OK, head=…
#     allowed=… denied=… approvals_required=… shadow=… outcomes committed=… failed=… unknown=… reconciled=…
```


### Anchoring and the audit pack

The chain and signatures show the entries were not edited after they were
signed. Anchoring shows *when* they existed, with evidence from someone
other than the operator. With `--anchor-every N` and/or `--anchor-interval
DURATION`, the gate seals new entries into numbered **epochs** on a
background thread, never on the request path, and anchors each one with an
RFC 3161 timestamp authority and Sigstore Rekor
([ANCHORING.md](ANCHORING.md#scheduled-anchoring-of-the-decision-ledger)):

```bash
cloakpipe mcp-proxy --manifest release.yaml --upstream "…" \
  --anchor-every 500 --anchor-interval 10m
# defaults: --tsa https://freetsa.org/tsr, --rekor https://rekor.sigstore.dev,
# with their public roots and key built in (--tsa-root / --rekor-key to
# override, --no-tsa / --no-rekor to skip one)
```

An anchor that fails prints `cloakpipe: anchor.failed epoch=… seq=a..b
anchor=rfc3161|rekor error=…` on stderr and is retried (by later runs too).
On exit, the gate seals what is left and anchors it once more.

An auditor gets one file and checks it offline:

```bash
cloakpipe ledger export --out audit-pack.tar        # [--since 30d] [--until 2026-10-31]
cloakpipe verify audit-pack.tar --key <gate public key hex or key file>
# pack: 7 files, signed by ed25519:… (pinned), OK
# entries: 1204 (seq 0..1203), chain OK, signatures OK
# anchors: 3 epochs (seq 0..1203), RFC3161 OK (3/3), Rekor OK (3/3 inclusion proofs)
# gaps: none
# denials: 41, approvals: 6 required, 5 granted, unknown side effects: 1, reconciled: 1
# manifests: sha256:…
# result: OK
```

The pack is a plain tar: `pack.json` (the pack manifest, listing every file
with its SHA-256 and signed by the gate key), `entries.jsonl`,
`gate.pub.json`, `manifests.json` (the manifest and policy digests the
entries name) and `anchors/epoch-<n>.json` (each epoch head with its RFC
3161 token and Rekor entry). A `--since` / `--until` range widens to whole
epochs, so every epoch in the pack can be checked against its entries.

`cloakpipe verify` (and the standalone `cloakpipe-verify pack
audit-pack.tar`, or just `cloakpipe-verify audit-pack.tar`, built from the
`cloakpipe-verify` crate alone) trusts nothing in the pack. Without `--key`
it checks against the pack's own key and says `not pinned`. TSA tokens must
chain to `--tsa-root` (default: the freetsa.org and DigiCert roots built
in), and Rekor entries must verify under `--rekor-key` (default: the
rekor.sigstore.dev key). It reports as **gaps** a missing epoch number,
entries no epoch covers before or between epochs, and an epoch with no
anchor. Entries after the last epoch are listed as `unanchored` and fail
only with `--require-anchors`. Any failure or gap exits 1.

With `--witness URL` another party countersigns each epoch, so that the
operator cannot replace the ledger with a rewritten one unnoticed; `verify
--witness-key FILE` checks it, apart from the anchors ([ANCHORING.md](ANCHORING.md#a-witness)).
