# Example: Claude Code's built-in tools under the gate

An MCP gate sees only MCP calls. Most of a coding agent's work is built-in:
shell commands, file reads and edits, web fetches. On one developer's
laptop, over 30 days, MCP was under 5% of the calls (`cloakpipe audit`).
`cloakpipe hook` puts the rest under the same gate, as a Claude Code
`PreToolUse` hook.

| File | What it is |
|---|---|
| [`cloakpipe.manifest.yaml`](cloakpipe.manifest.yaml) | Declares `Bash`, `Read`, `Edit`, `Write`, `Glob`, `WebFetch` (HTTPS only) and `WebSearch`, with their arguments. Any other tool is refused as `undeclared_tool`. |
| [`policies/coding.cedar`](policies/coding.cedar) | Refuses reading, writing or editing secrets files (`.env`, keys, cloud and registry credentials), a tripwire for dangerous shell commands (`git push --force`, `rm -rf /`, `cat .env`, `curl … \| sh`), and caps shell commands at 300 an hour. |

## Wire it in

In `.claude/settings.json` (the project's) or `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command",
        "command": "cloakpipe hook --manifest /path/to/cloakpipe.manifest.yaml --mode shadow" }] }
    ]
  }
}
```

Start with `--mode shadow`: every decision is recorded in the signed ledger
and nothing is denied. Remove it to enforce.

## What the hook does

Claude Code runs it before every tool call, with the call as JSON on stdin.

- **Refused**: it prints a `deny` decision with the reason, which the model
  sees, and the call does not run. This holds even with
  `--dangerously-skip-permissions`.
- **Allowed**: it prints nothing, and Claude Code's own permission rules
  decide as before. The hook never approves anything for you.
- **Any error** (a manifest that does not load, a ledger that cannot be
  written): exit 2, which Claude Code treats as a block. It fails closed.
- `mcp__*` tools are skipped: put MCP servers behind `cloakpipe mcp-proxy`.
  `--include-mcp` gates them here too, if the manifest declares them by
  their full `mcp__server__tool` name.

Each decision is a signed ledger entry, as with `mcp-proxy`, so
`cloakpipe ledger export` and `cloakpipe verify` work unchanged.

Try it without Claude Code:

<!-- check-docs: run hook cwd=examples/claude-code-hook -->
```bash
cd examples/claude-code-hook
export CLOAKPIPE_HOME=$(mktemp -d)
echo '{"tool_name":"Read","tool_input":{"file_path":"/repo/src/main.rs"}}' | cloakpipe hook --manifest cloakpipe.manifest.yaml
echo '{"tool_name":"Read","tool_input":{"file_path":"/repo/.env"}}' | cloakpipe hook --manifest cloakpipe.manifest.yaml
echo '{"tool_name":"Bash","tool_input":{"command":"git push origin main --force"}}' | cloakpipe hook --manifest cloakpipe.manifest.yaml
```

<!-- check-docs: expect hook -->
```text
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"CloakPipe refused Read: policy_denied (policy no-secret-files)"}}
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"CloakPipe refused Bash: policy_denied (policy no-dangerous-shell)"}}
```

The first call prints nothing: it is allowed.

## Draft yours from history

This manifest is a starting point. Your own history is a better one:

```bash
cloakpipe audit --captures caps/
cloakpipe infer caps/claude-code-builtin/ --release claude-code --out draft.yaml
cloakpipe infer caps/claude-code-builtin/ --diff draft.yaml    # what it would have refused
```

`infer` may mark `Write` as `side_effect: true`. Delete that line: the hook
refuses to start with it, because exactly-once tracking needs an outcome and
a task context the hook never has.

## Limits

- **Shell commands are text.** The `Bash` rules catch the common forms of a
  dangerous command, not every spelling of it. They are a tripwire, not a
  sandbox. Claude Code's own sandbox and permission rules still apply.
- **Names, not targets.** A symlink named `notes.txt` that points at `.env`
  is read.
- **Claude Code only.** Codex and Cursor have no equivalent hook wired up
  yet.
