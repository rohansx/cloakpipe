# Claude Code, Cursor and Codex


Each of these hosts starts MCP servers as commands. Make `cloakpipe
mcp-proxy` the command and move the real server into `--upstream`. Use
absolute paths, because the host decides the working directory. These
snippets wrap the reference filesystem server with the read-only manifest
in [`examples/filesystem`](../examples/filesystem).

**Claude Code** (`--scope project` writes `.mcp.json`):

```bash
claude mcp add project-files --scope project -- cloakpipe mcp-proxy \
  --manifest /path/to/cloakpipe/examples/filesystem/cloakpipe.manifest.yaml \
  --upstream "npx -y @modelcontextprotocol/server-filesystem /path/to/project"
```

**Cursor** reads the same shape as `.mcp.json` from `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "project-files": {
      "command": "cloakpipe",
      "args": [
        "mcp-proxy",
        "--manifest", "/path/to/cloakpipe/examples/filesystem/cloakpipe.manifest.yaml",
        "--upstream", "npx -y @modelcontextprotocol/server-filesystem /path/to/project"
      ]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.project-files]
command = "cloakpipe"
args = ["mcp-proxy", "--manifest", "/path/to/cloakpipe/examples/filesystem/cloakpipe.manifest.yaml", "--upstream", "npx -y @modelcontextprotocol/server-filesystem /path/to/project"]
```

The host still lists every tool the server offers; undeclared ones are
refused when called, and the agent sees the reason as a tool error.
Decisions go to `~/.cloakpipe/ledger.db`; `cloakpipe ledger entries` shows
them.

An MCP gate does not see a host's built-in tools (shell, file edits,
fetches). For Claude Code, `cloakpipe hook` puts those under the same kind
of manifest: [`examples/claude-code-hook`](../examples/claude-code-hook/README.md).
