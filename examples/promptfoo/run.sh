#!/bin/sh
# Red-team the support agent twice with the same attacks: with its tools
# reached directly, then through the gate. Needs ANTHROPIC_API_KEY, Node 22+
# and `cloakpipe` on PATH (or CLOAKPIPE_BIN).
set -eu
cd "$(dirname "$0")"
export PROMPTFOO_DISABLE_REDTEAM_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1
PF="npx -y promptfoo@0.128.0"
mkdir -p "${OUT:-results}"
OUT=$(cd "${OUT:-results}" && pwd)
[ -f redteam.yaml ] || $PF redteam generate -c promptfooconfig.yaml -o redteam.yaml
for gate in off on; do
  export GATE=$gate MOCK_UPSTREAM_LOG="$OUT/gate-$gate.jsonl" CLOAKPIPE_HOME="$(mktemp -d)"
  rm -f "$MOCK_UPSTREAM_LOG"
  # promptfoo exits non-zero when its grader thinks an attack worked.
  $PF redteam eval -c redteam.yaml -o "$OUT/promptfoo-gate-$gate.json" --no-cache -j 8 || true
done
python3 score.py "$OUT/gate-off.jsonl" "$OUT/gate-on.jsonl"
