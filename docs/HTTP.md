# MCP over HTTP

Either side of the gate can speak MCP's Streamable HTTP transport (spec
rev 2025-06-18) instead of stdio. Every `tools/call` gets the same
decision, refusal and ledger entry as over stdio.

**Agents connect over HTTP** with `--listen`:

```bash
cloakpipe mcp-proxy --listen 127.0.0.1:8900 \
  --manifest examples/support-agent/cloakpipe.manifest.yaml \
  --task-context examples/support-agent/task-context.json \
  --operations-db ops.db \
  --upstream "python3 examples/support-agent/mock_upstream.py"
# stderr: cloakpipe: MCP over HTTP listening on http://127.0.0.1:8900/mcp
claude mcp add --transport http support-tools http://127.0.0.1:8900/mcp
```

- `POST /mcp` takes one JSON-RPC message and answers a request with one
  `application/json` response (a notification gets `202`). There are no
  SSE response streams and no `GET /mcp` stream (`405`), so server-sent
  notifications such as progress or `tools/list_changed` are not relayed
  to HTTP agents.
- `initialize` issues an `Mcp-Session-Id`, which every later request must
  carry (`400` without one, `404` for an unknown one). `DELETE /mcp` ends
  the session. All sessions share the one upstream; each request is
  forwarded under a gate-unique id, so sessions never mix up replies, and
  a `notifications/cancelled` only cancels a request of its own session.
- One gate can serve several tasks: with `--admin-listen`, `initialize` must
  carry a session token in `CloakPipe-Session` and each agent's calls are
  decided against its own task ([SESSIONS.md](SESSIONS.md)).
- `GET /health` returns `{"status":"ok","release":...,"release_digest":...,"mode":...}`
  and needs no token. With the token (or when none is set) it also lists the
  manifest's `tools`.
- A browser `Origin` must be a loopback origin or the gate's own
  (DNS rebinding). `--listen-token-file FILE` requires
  `Authorization: Bearer <token>` on every `/mcp` request
  (`claude mcp add --transport http ... --header "Authorization: Bearer <token>"`).
  The gate warns when it binds a non-loopback address; do that only with
  a token.
- Ctrl-C or SIGTERM stops it; side-effecting calls still in flight are
  recorded as `unknown`, as over stdio.

**The upstream is an HTTP MCP server** with `--upstream-url` (instead of
`--upstream`):

```bash
cloakpipe mcp-proxy --manifest cloakpipe.manifest.yaml \
  --upstream-url https://tools.example.com/mcp \
  --upstream-header "Authorization: env:TOOLS_AUTH"
```

The gate POSTs each message with the given headers (an `env:VAR` value is
read from the environment at start-up; values are never logged), accepts
JSON or SSE replies, and carries the server's `Mcp-Session-Id` and the
negotiated `MCP-Protocol-Version`. Upstream transport errors fail closed: a
connection error, an HTTP error status, or a reply that never comes answers
the agent with `upstream_unavailable` (JSON-RPC `-32003`), and a
side-effecting call that was sent becomes `unknown` in the operations store
and the ledger until reconciled. `--listen` and `--upstream-url` combine.
`--upstream-url` fronts one HTTP server; `--server` and `--tools-lock` take
stdio servers, also behind `--listen` (see
[Several servers and tool pinning](ACTION_BOUNDARY.md#several-servers-and-tool-pinning)).
HTTP servers behind `--server` are on the roadmap.

## Decisions for a framework's own tools

An agent framework that runs its tools itself has no MCP server to put the
gate in front of. With `--decide` the gate answers whether a call may run,
and the framework runs it:

```bash
cloakpipe mcp-proxy --listen 127.0.0.1:8900 --decide \
  --listen-token-file ~/.cloakpipe/listen.token \
  --manifest examples/support-agent/cloakpipe.manifest.yaml \
  --task-context examples/support-agent/task-context.json \
  --operations-db ops.db
# stderr: cloakpipe: decisions served on http://127.0.0.1:8900/decide (outcomes on /outcome)
```

Ask before each call, with the exact arguments the tool will run with:

```
POST /decide
{"tool": "read_ticket", "arguments": {"ticket_id": "T-1042"}}
```

| Answer (`200`) | What the framework does |
|---|---|
| `{"decision":"allow","call":N,...}` | run the tool, then report its outcome for `N` |
| `{"decision":"deny","reason":...,"message":...,"data":{...}}` | do not run it; the reason codes are those of a refused `tools/call` |
| `{"decision":"approve","reason":"approval_required","data":{"fingerprint":...}}` | do not run it; ask again once a receipt for this exact call exists ([APPROVALS.md](APPROVALS.md)) |
| `{"decision":"replay","result":{...}}` | do not run it: this side effect already happened; use the stored result |

Treat every other answer (`400`, `401`, `403`, `413`, `500`), a timeout or an
unreachable gate as a denial.

Then say what happened. `result` is the tool's output (a string, any JSON,
or an MCP result with a `content` list), and `is_error: true` marks a
failure. Send `error` only when the tool never answered, so its effect is
unknown:

```
POST /outcome
{"call": N, "result": "...", "is_error": false}
{"call": N, "error": "timed out"}
```

- A decision takes the same path as a `tools/call`: manifest, Cedar policy
  and its counters, approvals, operations store, signed ledger, events. If
  the decision cannot be written to the ledger, the answer is `deny`
  (`fail_closed`). With `--mode shadow` a call the manifest refuses is
  answered `allow`; every answer to a decided call carries the `mode`.
- `/decide` and `/outcome` check the token and the `Origin` as `/mcp` does,
  and a non-loopback address draws the same warning. `/mcp` itself is not
  served.
- With sessions ([SESSIONS.md](SESSIONS.md)), every `/decide` carries the
  `CloakPipe-Session` header; without a live session's token it is answered
  `deny` (`session_invalid`). `/outcome` needs no session.
- `call` is a random number, good for one outcome. An unknown, refused,
  already settled or pre-restart call gets `404` and changes nothing. The
  token is shared, so whoever holds it and a call's number can report that
  call's outcome.
- `"recorded": true` means the gate accepted the outcome. As over MCP, the
  ledger gets an outcome entry only for a side-effecting call, and an
  outcome entry that cannot be written is logged, not returned: the tool
  has already run.
- A side-effecting call without an outcome stays in flight, and the same
  call is refused as `reconcile_before_retry`. There is no timeout. The
  operation becomes `unknown` on an `error` outcome, when the gate stops or
  next starts, or when more than 10,000 calls of its session (100,000 in
  all) await an outcome: the oldest is given up. An operator then settles it with
  `cloakpipe operations reconcile`.
- Bodies over 2 MB are refused with `413`; shorten a longer result before
  reporting it, or the operation stays in flight.
- `--manifest` is required, except with `--capture`, which then allows
  every call and only records it.

What this mode cannot do:

- **It cannot make the framework ask.** The gate is not in the path of the
  call. Code in the agent's process can skip `/decide`, ignore its answer,
  run the tool with other arguments, or report a false outcome, and the
  ledger will not show it. Put tools that matter behind an MCP server only
  the gate can reach.
- **It cannot pin tools.** No server lists tool definitions, so there is
  nothing to compare: `--tools-lock` is refused and `tool_drift` never
  fires.
- **It cannot mask arguments.** The framework runs the tool with its own
  copy, so `--transform pii` is refused.

## Claude Code over HTTP

Run the gate as an HTTP server and point Claude Code at its URL. The gate
can then serve several agents, and needs no per-host command:

```bash
cloakpipe mcp-proxy --listen 127.0.0.1:8900 --listen-token-file ~/.cloakpipe/listen.token \
  --manifest /path/to/cloakpipe/examples/filesystem/cloakpipe.manifest.yaml \
  --upstream "npx -y @modelcontextprotocol/server-filesystem /path/to/project"
claude mcp add --transport http project-files http://127.0.0.1:8900/mcp \
  --header "Authorization: Bearer $(cat ~/.cloakpipe/listen.token)"
```

## Docker

The image runs the gate over HTTP by default: see
[INSTALL.md](INSTALL.md#docker).
