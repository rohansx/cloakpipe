# Install, build options and other commands

## One-line install

```sh
curl -fsSL https://cloakpipe.co/install.sh | sh
```

It downloads the release binary for your platform, checks its SHA-256 and
installs `cloakpipe` to `~/.local/bin`, without sudo. To read it first:
`curl -fsSL https://cloakpipe.co/install.sh -o install.sh; less install.sh; sh install.sh`.
The script is [`install.sh`](../install.sh) in this repository.

| Variable | Effect |
|---|---|
| `CLOAKPIPE_VERSION` | The release to install, `0.16.0` or `v0.16.0`. Default: the latest release |
| `CLOAKPIPE_INSTALL_DIR` | Where the binary goes. Default: `~/.local/bin` |
| `CLOAKPIPE_DRY_RUN=1` or `--dry-run` | Print what it would do and stop |

Prebuilt binaries are static Linux builds for x86_64 and arm64, and, from
the release after v0.16.0, macOS builds for Apple silicon and Intel. When a
release has no binary for your platform the script says so and runs `cargo install --locked
cloakpipe-cli` at the same version, if cargo is installed.

## With cargo

`cargo install --locked cloakpipe-cli@0.16.0` installs `cloakpipe` from
crates.io, and `cargo install --locked cloakpipe-verify@0.16.0` the
standalone verifier. From a checkout, use `--path crates/cloakpipe-cli`
(or `crates/cloakpipe-verify`) instead.

The default binary is the lean gate: `mcp-proxy` and its evidence tooling,
plus regex PII detection. Everything else is a cargo feature, off by
default:

| Feature | Adds |
|---|---|
| `ner` | ONNX Runtime and GLiNER-PII NER detectors for the PII transform and proxy |
| `rag` | the `tree` and `vector` subcommands and the proxy's `/v1/embeddings` and `/tree/*` routes |
| `certification` | Legacy: the evaluation import, certification and release audit pack commands ([docs/legacy/](legacy/README.md)). The certification gate in `mcp-proxy` is opt-in: it applies only when a certification flag (`--certification`, `--trust`, ...) is given; otherwise the manifest alone decides |
| `full` | All of the above |

```bash
cargo install --path crates/cloakpipe-cli --locked --features ner
```

## Docker

The image runs the gate over HTTP by default. Its entrypoint
([docker/gate-entrypoint.sh](../docker/gate-entrypoint.sh)) builds the
`mcp-proxy` flags from `CLOAKPIPE_*` variables:

```bash
docker build -t cloakpipe-gate .
openssl rand -hex 32 > listen.token
docker run --rm -p 127.0.0.1:8900:8900 \
  -v "$PWD/cloakpipe.manifest.yaml:/app/cloakpipe.manifest.yaml:ro" \
  -v "$PWD/listen.token:/run/secrets/listen.token:ro" \
  -v cloakpipe-data:/data \
  -e CLOAKPIPE_UPSTREAM_URL=https://tools.example.com/mcp \
  -e CLOAKPIPE_LISTEN_TOKEN_FILE=/run/secrets/listen.token \
  cloakpipe-gate
```

| Variable | Becomes |
|---|---|
| `CLOAKPIPE_UPSTREAM_URL` or `CLOAKPIPE_UPSTREAM` (one is required) | `--upstream-url` (an HTTP MCP server) or `--upstream` (a command inside the container) |
| `CLOAKPIPE_UPSTREAM_HEADER` | one `--upstream-header` (`Name: value`, the value may be `env:VAR`) |
| `CLOAKPIPE_MANIFEST` (default `/app/cloakpipe.manifest.yaml`) | `--manifest`; mount yours there |
| `CLOAKPIPE_LISTEN` (default `0.0.0.0:8900`) | `--listen` |
| `CLOAKPIPE_LISTEN_TOKEN_FILE` | `--listen-token-file`; required on a non-loopback address unless `CLOAKPIPE_INSECURE_NO_TOKEN=1` |
| `CLOAKPIPE_TOOLS_LOCK` | `--tools-lock` (with `CLOAKPIPE_UPSTREAM`) |
| `CLOAKPIPE_WEBHOOK_URL`, `CLOAKPIPE_WEBHOOK_SECRET_FILE`, `CLOAKPIPE_WEBHOOK_FORMAT` | `--webhook`, `--webhook-secret-file`, `--webhook-format` |
| `CLOAKPIPE_OTEL_ENDPOINT`, `CLOAKPIPE_EVENTS_LOG` | `--otel-endpoint`, `--events-log` |

Arguments after `gate` are added to the flags (`docker run ... cloakpipe-gate
gate --mode shadow`). The decision ledger, the gate key and the operations
store live on the `/data` volume (`CLOAKPIPE_HOME=/data`); the health check
asks `GET /health`. [docker/compose.example.yaml](../docker/compose.example.yaml)
runs the gate in front of the support-agent example's tools over HTTP.

Any other command runs `cloakpipe` itself: `docker run -p 8900:8900 -e
OPENAI_API_KEY=... cloakpipe-gate start` is the PII proxy with the bundled
config, as the root `docker-compose.yml` does.

## PII pseudonymization

PII pseudonymization is a separate, opt-in transform: `--transform pii`
replaces PII in allowed calls' arguments with tokens and puts the values
back in results. The manifest is always checked on the raw arguments. The
same regex engine also runs as an OpenAI- and Anthropic-compatible HTTP
proxy (`cloakpipe start`); see [Other commands](#other-commands).

## Other commands

| Command | Purpose |
|---|---|
| `cloakpipe audit` | Report what local coding agents did, from their session files ([AUDIT.md](AUDIT.md)) |
| `cloakpipe discover` | List the MCP servers local coding agents are configured with, and which run outside the gate ([DISCOVER.md](DISCOVER.md)) |
| `cloakpipe hook` | Gate Claude Code's built-in tools ([example](../examples/claude-code-hook/README.md)) |
| `cloakpipe approve` | Sign an approval receipt for one exact call |
| `cloakpipe approvals keys` | Fetch an approval broker's approver public keys as `--approver-key` files |
| `cloakpipe action fingerprint` | Print the fingerprint of a call |
| `cloakpipe operations list` / `reconcile` | Inspect side-effecting calls; settle an `unknown` one |
| `cloakpipe ledger entries` / `public-key` / `export` | Read the decision ledger, print the gate key, write an audit pack |
| `cloakpipe release keygen` | Make an Ed25519 key file (approver keys, a gate key you manage yourself) |
| `cloakpipe start` | The regex PII proxy for OpenAI- and Anthropic-compatible APIs (writes `cloakpipe.toml` on first run) |
| `cloakpipe test --text "..."` | Show what PII detection finds in a string |
| `cloakpipe scan` | Mask PII in `.txt`/`.md`/`.json`/`.csv` files |
| `cloakpipe mcp` | An MCP server exposing the PII tools (`pseudonymize`, `rehydrate`, `detect`, ...) |

LangChain and LlamaIndex wrappers for the PII proxy live in
[`integrations/`](../integrations); they do not gate tool calls.

## Crate map

A Cargo workspace under `crates/`.

| Crate | Responsibility |
|---|---|
| [`cloakpipe-cli`](../crates/cloakpipe-cli) | The `cloakpipe` binary. |
| [`cloakpipe-gate`](../crates/cloakpipe-gate) | The gate's decisions, independent of any transport: contract, Cedar and approval checks, approval broker client, operations store, gate events. |
| [`cloakpipe-mcp`](../crates/cloakpipe-mcp) | The MCP gate: stdio and HTTP transports, the interceptor that runs each decision, ledger writes, tool pinning. |
| [`cloakpipe-release`](../crates/cloakpipe-release) | Manifests (v1 and legacy), tool contracts, the approval condition language, call fingerprints. |
| [`cloakpipe-policy`](../crates/cloakpipe-policy) | Cedar evaluation and the persistent call counters. |
| [`cloakpipe-receipt`](../crates/cloakpipe-receipt) | DSSE envelopes and signed approval receipts. |
| [`cloakpipe-ledger`](../crates/cloakpipe-ledger) | The decision ledger, epochs, the gate key, audit pack export. |
| [`cloakpipe-anchor`](../crates/cloakpipe-anchor) | RFC 3161 and Rekor clients, Merkle batching. |
| [`cloakpipe-verify`](../crates/cloakpipe-verify) | The standalone offline verifier; depends on no evidence producer. |
| [`cloakpipe-core`](../crates/cloakpipe-core) | PII detection, pseudonymization, encrypted vault. |
| [`cloakpipe-proxy`](../crates/cloakpipe-proxy) | The LLM HTTP proxy (PII). |
| [`cloakpipe-audit`](../crates/cloakpipe-audit) | JSONL/SQLite audit log for the HTTP proxy. |
| [`cloakpipe-cert`](../crates/cloakpipe-cert) | Legacy certification (`certification` feature). |
| [`cloakpipe-tree`](../crates/cloakpipe-tree), [`cloakpipe-vector`](../crates/cloakpipe-vector) | Optional RAG tooling (`rag` feature). |
| [`cloakleak`](../crates/cloakleak), [`cloakleak-cli`](../crates/cloakleak-cli) | A PII-leak benchmark run as a CI gate for the PII transform. |
| [`cloakpipe-local`](../crates/cloakpipe-local) | Placeholder; not implemented. |
