# Design: sessions, budgets and the loop breaker

Status: proposal, planned for v0.17; nothing here is implemented. It covers steps 2 and 3 of
v0.16 in the technical specification, fitted to the code after `ToolGate`
moved to `cloakpipe-gate`.

## What the code does today

- A gate has one task for life. `ToolGate.task` feeds the contract check,
  Cedar, `approve` and `operation_key`. The task id is also copied at start-up
  into `EntryBase` (ledger entries) and the broker's `Verifier`.
- `ToolGate::authorize` is part of a decision. `Interceptor::decide_agent`
  (`proxy.rs`) adds shadow handling, the Cedar counter, the operations store
  and the ledger write, all under one mutex.
- `state.db` holds the Cedar counters. It defaults to
  `$CLOAKPIPE_HOME/state.db`, so **all of a user's gates share it**.

## Types and functions

One new module, `cloakpipe-gate/src/session.rs`. No identity, budget or store
crate until something else needs one.

| Item | Change |
| --- | --- |
| `Session` | New: `id`, `task`. What a call is decided against |
| `SessionStore` | New, with its own connection to `state.db`: `open`, `resolve(token)`, `load`, `set_task`, `close`, `charge`, `uncharge` |
| `ToolGate` | `authorize_in(&Session, …)`, likewise `operation`, `approval_request`, `request_approval`. The current methods call these with the implicit session |
| `Denial` | New: `SessionInvalid`, `BudgetExceeded`, `LoopDetected` |
| `Interceptor` | `on_agent_line_in(session, line)` |
| `InFlight` | Carries the task id, instead of `EntryBase`: replies settle on another thread |
| `Hub.sessions` | A map from MCP session id to `Session` id, instead of a set |
| `operations` table | New nullable `task_id`: today the start-up sweep records a lost operation under the *new* process's task |

**Implicit session.** `--task-context` builds one in-memory `Session` with no
id, and its ledger entries keep their current members. It exists only without
an admin listener or `CLOAKPIPE_SESSION`; combining those with
`--task-context` is a start-up error. Otherwise an agent could drop its token
to escape its limits.

**HTTP.** `initialize` must carry `CloakPipe-Session`, which is bound to the
`Mcp-Session-Id`. `/decide` needs the header on every request; `/outcome`
does not, as its random call id already names one call.

**Stdio.** The gate reads `CLOAKPIPE_SESSION` at launch and looks it up in
`state.db`. It must remove the variable from the upstream's environment, which
child processes inherit.

**Admin listener.** `--admin-listen ADDR --admin-key-file FILE`, off by
default: a second axum router for `/admin/v1/sessions`, always keyed. It has
its own `SessionStore`, so it never waits for the interceptor's mutex. One
gate per `state.db` hosts it; stdio gates only read the database. Each call
re-reads its session row, so a change or close applies to the next call.

## State

```sql
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  token_hash BLOB NOT NULL UNIQUE,   -- SHA-256 of a 256-bit random token
  release TEXT NOT NULL,             -- release name, as in gate_calls
  principal TEXT,                    -- a label until v0.17 authenticates it
  parent TEXT REFERENCES sessions(id),
  task TEXT NOT NULL,                -- context JSON, raw
  max_steps INTEGER,                 -- NULL: the manifest's limit
  state TEXT NOT NULL,               -- active | exhausted | closed
  reason TEXT,                       -- why it is exhausted
  opened_at INTEGER NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE session_calls (         -- a forwarded call, per session charged
  charge TEXT NOT NULL, session TEXT NOT NULL REFERENCES sessions(id),
  tool TEXT NOT NULL, fingerprint BLOB NOT NULL, at INTEGER NOT NULL,
  PRIMARY KEY (charge, session)
);
CREATE INDEX session_calls_by_session ON session_calls (session, at);
```

Usage is counted from rows, which go when the session ends. `Counters::open`
leaves permissions to the umask; a file holding task contexts must be created
`0600`, as `OperationStore::open` does.

## Budgets and the loop breaker

Limits come from an optional manifest block, `loop: {max_steps, max_repeats,
repeat_window}`, and a per-tool `max_calls`. A session may only lower them. A
manifest without them keeps its digest. An implicit session counts in memory
until the process ends.

**Concurrency.** A step or call always costs 1, so nothing needs reserving:
`charge` checks and counts in one `BEGIN IMMEDIATE`. It verifies that the
session and its ancestors are active, counts their rows, then inserts a row
for each or marks the session `exhausted`. This extends the
`record_forwarded` / `forget_forwarded` pattern. The database lock makes it
safe across gates; the mutex covers only one process. A crash after a charge
over-counts by one. Dollar budgets (v0.18) will need real reservations.

**Order.**

1. Refuse if the session is not active.
2. `authorize_in`: contract, Cedar, approval. If approval is required but no
   budget is left, answer `budget_exceeded`, so nobody approves a doomed call.
3. Operations store. A replay is answered here and never charged.
4. `charge`. If refused, `unstart` the operation.
5. Ledger entry, then forward. If the entry fails, `uncharge`.

Only forwarded calls count: a retry after `approval_required` is not a loop.
Shadow mode charges and records the finding but does not mark the session
`exhausted`. A store error is `fail_closed` in both modes.

## Approvals need a fix first

A fingerprint covers release, tool and arguments, not the task, and receipts,
denial markers and the broker's maps are keyed by it alone. With two tasks in
one gate, one receipt overwrites the other and one denial blocks both. Key the
maps by task id and fingerprint, put `task_id` on `BrokerRequest`, and keep
explicit sessions' files in `<approvals>/<sha256(taskId)>/`.

`PATCH` must not change `taskId`: operation ids derive from it, so a completed
side effect could run again.

## Where the spec does not fit

| Spec | Code | Proposal |
| --- | --- | --- |
| SQLite budgets are per gate | `state.db` is shared | Scope by session |
| Budgets before Cedar | Calls are counted last | The order above |
| Reserve, then settle | Unit costs are known | Charge and undo |
| Limits per profile | No profiles before v0.17 | Manifest block and session limits |
| Session entries in v0.16, entry v2 in v0.17 | `decision/v1` already gained an optional `tools_lock`; the verifier accepts unknown members and events | Optional `session` member, `session.open` and `session.close` events in v1 |
| `evaluate(call, session, origin)` | The rest of the pipeline is in `proxy.rs` | Extract it when the LLM plane calls it (v0.18) |

## Tests

| Part | Proof |
| --- | --- |
| Compatibility | Existing suites pass unedited |
| Isolation | Same call, two HTTP sessions: allowed in one, `scope_mismatch` in the other; each outcome entry has its own `task_id` |
| Trust | The listen token cannot use the admin API; no session token is `session_invalid` |
| Live changes | `PATCH`, then `DELETE`, between calls of a running stdio gate |
| Concurrency | Two processes, 8 threads each, `max_steps: 40`: exactly 40 calls forwarded; the same with a parent and two children |
| Undo | A replay or failed ledger write leaves the count unchanged |
| Loop breaker | Call `max_repeats + 1` is `loop_detected`; approval retries are not; the window expires |
| Approvals | Two tasks, same arguments, one approved and one denied: neither affects the other |

## Open questions

1. **Opaque or signed tokens?** Opaque: the row is read on every call anyway,
   and a close takes effect at once.
2. **How does a stdio gate learn a new session?** It does not: one session per
   process. Changes to that session arrive through `state.db`.
3. **What if an implicit session is exhausted?** Restart the gate. A shared
   HTTP gate should use real sessions.
4. **Is polling a read-only tool a loop?** Yes in v0.16, as `loop:` is opt-in.
   Add a per-tool override if users hit it.
5. **`--capture` with several sessions?** Refuse it in v0.16: a capture file
   records one task.
