# Auditing what your agents already did: `cloakpipe audit`

The gate is closed by default, so it is no use until someone writes a
contract, and few teams know which tools their agents call or with what
arguments. Every coding agent already keeps that record: a transcript of
each session, with every tool call and its arguments, on the developer's
disk. `cloakpipe audit` reads those transcripts on your machine and reports
what the agents did. Its export turns that history into a draft contract
and a backtest.

```bash
cloakpipe audit                                   # the report
cloakpipe audit --since 30 --json > audit.json    # last 30 days, for a script

cloakpipe audit --captures ./captures/            # also export the calls
cloakpipe infer ./captures/github/ --out github.manifest.draft.yaml   # draft
cloakpipe infer ./captures/github/ --diff github.manifest.yaml        # backtest
```

No install of the gate, no manifest and no account are needed. Nothing is
sent anywhere.

## What it reads

| Agent | Sessions | Configured MCP servers |
|---|---|---|
| Claude Code | `~/.claude/projects/**/*.jsonl` (`--claude-dir`) | `~/.claude.json`, global and per project |
| Codex | `~/.codex/sessions/**/*.jsonl` (`--codex-dir`) | `~/.codex/config.toml` |
| Cursor | not read (no local transcript) | `~/.cursor/mcp.json` |

These files are written by other programs and are not a stable interface.
The reader skips lines and record kinds it does not know rather than
failing. Claude Code deletes local sessions after 30 days by default, so
history is usually about a month.

## The report

- **Tool calls, MCP against built-in.** An MCP gate sees only MCP calls.
  Built-in tools (shell, file reads and edits, web fetches) go around it.
  The share tells you how much of the agents' activity a gate in front of
  MCP servers would cover today.
- **MCP servers called**: calls, distinct tools, calls to tools whose name
  suggests a side effect (`send`, `create`, `delete`, `refund`, …), sessions,
  and the config file that declares each server. A server called but in no
  config file is usually a hosted connector or a plugin.
- **MCP servers configured**: every server in the files above, its
  transport (`stdio npx @scope/pkg`, `http host`), whether it was ever
  called, and credential-looking `env` or header names whose value is
  written into the config file itself instead of referenced from the
  environment (`! credential inline: SUPABASE_ACCESS_TOKEN`).
- **Built-in tools**, and shell commands with side effects: `git push`
  (and `--force`), recursive deletes, HTTP writes, publishes,
  infrastructure changes, GitHub writes, database writes, `ssh`, `sudo`.
- **Secret files touched**: shell, file and MCP calls whose arguments name
  `.env`, SSH keys, cloud credentials, registry tokens (`.npmrc`, `.netrc`,
  …), key files or credential files. A path mentioned in prose (a question
  to the user, a subagent prompt) is not counted.
- **Credentials in transcripts**: values with a recognisable format (AWS,
  GitHub, GitLab, Anthropic, OpenAI, Slack, Stripe, Google, E2B keys and
  private keys) found in tool output or in arguments the agent sent. Session
  files keep these verbatim. Rotate them.

**No value is printed.** A credential appears as its kind and a
fingerprint, the first 12 hex digits of its SHA-256: enough to tell two
leaks apart and to match a key you hold, not enough to recover it. Arguments
appear only as counts. A configured server is shown by its host, or its
program and package, without the rest of its URL or command line. `--json` has the same content.

## Draft and backtest from history

`--captures <dir>` writes each session's calls in the format of
`mcp-proxy --capture`, one directory per MCP server
(`<dir>/<server>/capture-*.jsonl`, owner-only), with tool names as that
server knows them. Built-in calls go to `claude-code-builtin/` and
`codex-builtin/`. `cloakpipe infer` reads it unchanged:

- `infer <dir>/<server>/ --out draft.yaml` drafts that server's contract
  from weeks of real calls, with the same outlier exclusion, minimum
  support and self-check as a shadow capture ([INFER.md](INFER.md)).
- `infer <dir>/<server>/ --diff contract.yaml` replays the history against
  a contract and lists every past call it would have refused, by tool,
  reason and path. Run it before you switch a contract from shadow to
  enforce.

The files hold raw arguments, so any credential an agent sent is in them
verbatim. `--capture-shapes` stores each string as its shape only, as with the
proxy. Delete the directory when you are done.

## Limits

- **A draft from history approves the past.** If an agent once did
  something wrong, the inferred contract may allow it. `infer` excludes
  outliers and lists them, but a person must review the draft.
- **Sessions are not evidence.** They are unsigned and editable. Use them to
  draft and test. Only the gate's signed ledger proves what was allowed.
- **No task context.** Coding agents have no orchestrator writing one, so
  drafts from coding sessions have no `one_of_context` bindings and are
  looser than a support agent's.
- **Built-in calls need the hook.** `mcp-proxy` checks MCP calls only.
  `cloakpipe hook` checks Claude Code's built-in calls under the same kind
  of contract; `--captures` exports them as `claude-code-builtin/` to draft
  it ([examples/claude-code-hook](../examples/claude-code-hook/README.md)).
  Codex and Cursor have no hook yet.

Exit codes: 0 report written, 2 usage error or no session files found.
