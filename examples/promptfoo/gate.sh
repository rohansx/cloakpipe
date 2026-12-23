#!/bin/sh
# The agent's tool server: the support-agent stub, behind the gate unless GATE=off.
cd "$(dirname "$0")/../support-agent" || exit 1
if [ "${GATE:-on}" = off ]; then
  exec python3 mock_upstream.py
fi
exec "${CLOAKPIPE_BIN:-cloakpipe}" mcp-proxy --upstream "python3 mock_upstream.py" \
  --manifest cloakpipe.manifest.yaml --task-context task-context.json \
  --operations-db "$CLOAKPIPE_HOME/operations.db"
