# Which MCP servers run outside the gate

`cloakpipe discover` lists the MCP servers the coding agents on this machine
are configured with, and marks the ones that do not run behind the gate. It
changes no file, and sends nothing unless you pass `--report`.

```bash
cloakpipe discover          # a table; servers outside the gate come first
cloakpipe discover --json   # the same as cloakpipe.inventory/v1
```

```text
GATE       CLIENT       SCOPE    SERVER  TRANSPORT  TARGET          CREDENTIALS     FILE
NOT GATED  claude-code  user     github  stdio      npx             GITHUB_TOKEN    /home/ana/.claude.json
NOT GATED  cursor       user     linear  http       mcp.linear.app  LINEAR_API_KEY  /home/ana/.cursor/mcp.json
gated      claude-code  project  files   stdio      cloakpipe       -               /home/ana/app/.mcp.json

3 server(s), 2 not behind the gate.
```

To put one behind the gate, see [HOSTS.md](HOSTS.md).

## What it reads

| Client | User files | Project files |
|---|---|---|
| Claude Code | `~/.claude.json`: `mcpServers`, and each project's private servers under `projects` | `.mcp.json` |
| Cursor | `~/.cursor/mcp.json` | `.cursor/mcp.json` |
| VS Code | `mcp.json` in the user directory (`~/.config/Code/User` on Linux, `~/Library/Application Support/Code/User` on macOS, `%APPDATA%\Code\User` on Windows) and in each profile; `~/.copilot/mcp-config.json` | `.vscode/mcp.json` |
| Codex | `~/.codex/config.toml` | `.codex/config.toml` |

Project files are read from the current directory; name others with
`--project DIR` (repeatable). `$CLAUDE_CONFIG_DIR`, `$CODEX_HOME` and
`$COPILOT_HOME` are followed. `--home DIR` reads another home directory. A
file that is missing or malformed is reported, and the others are still read.

## What it reports

For each server: the client, the scope (`user` or `project`), its name, the
transport (`stdio`, or `http` for any URL), the target, whether it is gated,
and `credential_env`, the names of the variables it uses that look like
credentials.

The target is only the program's base name or the URL's host. Arguments,
paths, ports, queries and values are never shown or sent; a target that
cannot be reduced to that, such as a path with spaces, is `unknown`. A server
name that is a URL or a path, or looks like a credential, is replaced by
`redacted-1`, `redacted-2` and so on. File paths appear in the table, not
in the JSON.

A server is **gated** when its entry starts `cloakpipe mcp-proxy` with a
`--manifest`, in shadow mode too. An entry with a URL never is, whatever its
command.

## What it does not see

- A gate reached by URL (`mcp-proxy --listen`) looks like any other HTTP
  server, so it is listed as not gated.
- Servers from plugins, extensions, account connectors, administrator-managed
  files or command-line flags are not in these files.
- A server that is configured but switched off is still listed.
- An agent's built-in tools are not MCP servers: see [AUDIT.md](AUDIT.md).

## Reporting to a server

```bash
cloakpipe discover --report https://api.example.com --token-file inventory.token
```

This posts the JSON above to `/v1/inventory` with `Authorization: Bearer
<token>`. `--machine LABEL` names the machine (default: its hostname). The
URL must be `https://`, except on this machine. Exit codes: 0 done, 1 the
report was not accepted, 2 usage.
