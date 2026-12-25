# Sessions, budgets and the loop breaker

A gate started with `--task-context` serves one task: its *implicit*
session. To serve several tasks from one gate, or to change or end a task
while the gate runs, open sessions through the admin API. Each has its own
task context, lifetime and budget, and every call is decided for the session
of the agent that makes it.

## Start the gate

Make two secrets, each in a file only its owner can read:

```bash
(umask 077; openssl rand -hex 32 > admin.key; openssl rand -hex 32 > listen.token)
chmod 600 admin.key listen.token   # if they exist already
```

The gate warns at start-up when others can read either file.

```bash
cloakpipe mcp-proxy --listen 127.0.0.1:8900 --listen-token-file listen.token \
  --admin-listen 127.0.0.1:8901 --admin-key-file admin.key \
  --manifest examples/support-agent/cloakpipe.manifest.yaml \
  --operations-db ops.db \
  --upstream "python3 examples/support-agent/mock_upstream.py"
```

`--admin-listen` needs `--admin-key-file`, `--listen` and `--manifest`. The
gate then has **no implicit session**: a call without a session token is
refused as `session_invalid`, and `--task-context` is a start-up error, since
an agent could otherwise drop its token to escape its limits. `--capture`,
which records one task, is refused too, and so is `--transform pii`: all tasks
would share one vault, and one could read back another's values.

Give the admin key to the system that assigns tasks, never to an agent. It
must differ from the listen token. Without `--listen-token-file` the session
token alone identifies an agent.

## Open a session

Every user of the machine can read a command line, so keep the key and the
task context off it. curl reads both from files or stdin (`@`):

```bash
(umask 077; printf 'Authorization: Bearer %s\n' "$(< admin.key)" > admin.header)

curl -s http://127.0.0.1:8901/admin/v1/sessions \
  -H @admin.header -H 'Content-Type: application/json' -d @- <<'JSON'
{"task": {"taskId": "t-981", "ticket": {"customer_email": "dana@customer.example"}},
 "principal": "agent:support-bot", "ttl": "30m", "limits": {"max_steps": 40}}
JSON
```

```json
{"session": "ses_…", "token": "cps_…", "task_id": "t-981", "state": "active", "expires_at": "…", "limits": {"max_steps": 40}}
```

The answer (abridged here) is the only place the token appears. The gate keeps its SHA-256.

| Member | Meaning |
|---|---|
| `task` | Required. The task context, with a non-empty string `taskId`. |
| `ttl` | How long the session lasts: `30m`, `2h`, at most `30d`. Default `1h`. |
| `limits.max_steps` | The most calls it may make. It can lower the manifest's `loop.max_steps`, not raise it. |
| `parent` | A live session of the same release. The child ends with it at the latest, and each of its calls also counts against the parent's budget. |
| `principal` | A label for the ledger. Nothing authenticates it yet. |
| `release` | The release name whose gates take the session. Default: this gate's. |

Unknown members are refused, so a limit the gate does not know is an error
and not a limit that silently does nothing.

| Request | Effect |
|---|---|
| `GET /admin/v1/sessions` | the sessions neither closed nor expired |
| `GET /admin/v1/sessions/<id>` | one session: `active`, `exhausted` (with a `reason`), `closed` or `expired` |
| `PATCH /admin/v1/sessions/<id>` with `{"task": …}` | replaces the task context. `taskId` must stay the same (`409`): operation ids derive from it, so a completed side effect could run again. |
| `DELETE /admin/v1/sessions/<id>` | closes the session and every session opened under it. `"recorded": false` in the answer means that it is closed but the ledger could not be written. |

Every request needs `Authorization: Bearer <admin key>`. No answer contains a
context value. The gate reads a session again on every call, so a change or
a close applies to the next call. A call already forwarded is not recalled.

## Use a session

**MCP over HTTP.** Send the token as `CloakPipe-Session` on `initialize`:

```json
{"mcpServers": {"support-tools": {
  "type": "http",
  "url": "http://127.0.0.1:8900/mcp",
  "headers": {
    "Authorization": "Bearer ${CLOAKPIPE_LISTEN_TOKEN}",
    "CloakPipe-Session": "${CLOAKPIPE_SESSION_TOKEN}"
  }
}}}
```

This is a `.mcp.json` for Claude Code, which fills in the variables from its
environment. Do not pass the tokens with `claude mcp add --header`: that puts
them on a command line and stores them in Claude Code's configuration.

The `Mcp-Session-Id` the gate returns is bound to that session for good; the
header is not read on later requests. Without a live session's token,
`initialize` is answered `403` with reason `session_invalid`.

**A framework's own tools** (`--decide`): send the header on every `/decide`.
`/outcome` needs none, as a call's number already names it.

**A stdio gate** serves one session, whose token it is started with:

```bash
CLOAKPIPE_SESSION="$TOKEN" cloakpipe mcp-proxy \
  --manifest examples/support-agent/cloakpipe.manifest.yaml --operations-db ops-stdio.db \
  --upstream "python3 examples/support-agent/mock_upstream.py"
```

It must use the same state database (`--state-db`) as the gate with the admin
listener, and an operations database (`--operations-db`) of its own: a running
gate locks its. It does not start if the token is empty, is unknown, has expired or
is for another release. The variable is not passed on to the tool server.

## Limits

The manifest sets limits for every session, the implicit one included
([MANIFEST.md](MANIFEST.md#limits)):

```yaml
loop:
  max_steps: 40          # calls in all
  max_repeats: 3         # the same call (tool and arguments) ...
  repeat_window: 5m      # ... within this time (default 10m)
tools:
  send_email:
    max_calls: 2         # calls to this tool
```

A call over a limit is refused and **stops the session**: every later call is
refused with the same reason, `budget_exceeded` or `loop_detected`, until
another session is opened. This includes `max_calls`: one call too many to one
tool stops them all. When a parent's budget runs out, its children stop too.

- Only `tools/call` counts. Listing tools, reading resources and other
  messages are free, also for a stopped session.
- Only forwarded calls count. A refused call, a retry while an approval is
  pending, and a side effect answered from the operations store do not.
- A call that needs approval when no budget is left is `budget_exceeded`, so
  nobody is asked to approve it.
- Polling a read-only tool with the same arguments is a loop like any other.
- Checking and counting are one transaction in the state database, so the
  budget holds across every gate that shares it. If the gate dies between
  counting a call and sending it, that call stays counted.
- If the state database cannot be read or written, calls are refused as
  `fail_closed`.
- `cloakpipe hook` refuses a manifest with limits: it runs once per call and has
  no session to count for.
- In shadow mode a limit reached is recorded and the call forwarded. The
  session is not stopped.
- An implicit session is counted in memory. Restarting its gate starts anew.

## Approvals

Requests, receipts and denials are kept per task. An explicit session's
receipts belong in `<approvals>/<sha256 of the taskId, hex>/`; a broker's are
written there. For `cloakpipe approve`, name that directory with `--out`:

```bash
cloakpipe approve ... --out "approvals/$(printf %s "$TASK_ID" | sha256sum | cut -d' ' -f1)/"
```

The implicit session's stay in the approvals directory itself. A broker
serving a gate with sessions must return the request's `task_id` in its
records: one without it is ignored ([APPROVALS.md](APPROVALS.md)).

## What is recorded

Entries of a session's calls and outcomes carry its `task_id` and
`"session": {"id": "ses_…"}`. Opening, changing and closing one append
`session.open`, `session.update` and `session.close`, whose `session` also has
the `principal`, `parent`, `max_steps`, `expires_at` and a keyed hash of the
task context. A session is opened or changed only if this is recorded. Expiry
has no entry of its own; `expires_at` says when. Entries of an implicit
session have no `session` member.

The task contexts themselves are in the state database, readable by its owner
only, until the session is closed. An expired session's are removed when the
next session is opened. Removed or replaced contexts are overwritten in the
database and its write-ahead log; backups and file system snapshots are yours
to handle.

## Stopping a gate

`--stop-file FILE` is the gate's off switch, with or without sessions. While
the file exists, every `tools/call` is refused as `emergency_stop`, in shadow
mode too, and each refusal is in the ledger. The gate looks on every call, so
a stop takes effect at once and outlives a restart. A file the gate cannot
look at counts as present.

```bash
touch gate.stop      # stop: nothing reaches a tool
rm gate.stop         # resume
```

With the admin API the same file is written for you, with a reason:

```bash
curl -s -X POST http://127.0.0.1:8901/admin/v1/kill -H @admin.header -d '{"reason": "refunds look wrong"}'
curl -s http://127.0.0.1:8901/admin/v1/kill -H @admin.header
curl -s -X DELETE http://127.0.0.1:8901/admin/v1/kill -H @admin.header -d '{"reason": "checked with finance"}'
```

```json
{"stopped": true, "stopped_at": "…", "reason": "refunds look wrong"}
```

`cloakpipe hook` has no stop file: a stopped gate does not stop tools that
only a hook guards.

A reason is required both ways. Without `--stop-file` the three requests are
answered `503`. Each stop and resume is appended to `<stop file>.log`, a plain
local file that is not part of the signed ledger. Stopping refuses new calls:
a call already forwarded still gets its answer, and one that never does is
`unknown` until [reconciled](ACTION_BOUNDARY.md#reconciling).

## What this does not protect against

- The session token is a bearer token: whoever holds it acts as that session.
  Neither listener speaks TLS. Keep them on loopback or behind a proxy that does.
- A process of the same user can read a stdio gate's environment, the admin
  key file and the state database. Run agents as another user.
- Two sessions with the same `taskId` share approvals and side effects.
- An `idempotency_key` without a `{task.…}` placeholder names the same operation
  in every task. It still runs only once: a second task that asks for it is
  refused as `operation_conflict` and never sees the first one's result, but it
  learns that the operation exists.
- There are no budgets in tokens or money yet.
