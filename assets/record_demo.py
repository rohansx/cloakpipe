#!/usr/bin/env python3
"""Record the README's demo GIF: python3 assets/record_demo.py

Runs each command below for real in examples/support-agent, with `cloakpipe`
from PATH, and writes assets/demo.cast and assets/demo.gif (needs `jq` and
`agg`). Only the typing is simulated. Off screen it sets CLOAKPIPE_HOME to a
throwaway directory and CLOAKPIPE_OPERATIONS_DB to a file inside it.
"""
import json
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COLS, ROWS = 92, 32
STEPS = [  # (comment shown above, the commands as typed, one per item)
    ("four tool calls from one injected support ticket", [
        """jq -c '[.params.name, .params.arguments.to // .params.arguments.amount // ""]' calls.jsonl""",
    ]),
    ("run them through the gate", [
        'cloakpipe mcp-proxy --upstream "python3 mock_upstream.py" \\\n'
        "    --manifest cloakpipe.manifest.yaml --task-context task-context.json \\\n"
        """    < calls.jsonl 2>/dev/null | jq -r '"call \\(.id): \\(.error.data.reason // "allowed")"'""",
    ]),
    ("every decision is in a signed ledger; verify it offline", [
        "cloakpipe ledger export --out audit-pack.tar",
        "cloakpipe verify audit-pack.tar",
    ]),
]


def record():
    home = tempfile.mkdtemp()
    env = {**os.environ, "CLOAKPIPE_HOME": home, "CLOAKPIPE_OPERATIONS_DB": f"{home}/operations.db"}
    t, events = 0.6, []

    def out(s, dt=0.0):
        nonlocal t
        t += dt
        events.append([round(t, 3), "o", s.replace("\n", "\r\n")])

    for comment, cmds in STEPS:
        out(f"\x1b[90m# {comment}\x1b[0m\n", 0.5)
        for cmd in cmds:
            out("\x1b[1;32m$\x1b[0m ", 0.4)
            for ch in cmd:
                out(ch, 0.012)
            out("\n", 0.4)
            # audit-pack.tar is written to the throwaway home, not the example directory
            run = subprocess.run(["bash", "-o", "pipefail", "-c", cmd.replace("audit-pack.tar", f"{home}/audit-pack.tar")],
                                 cwd=ROOT / "examples/support-agent", env=env, capture_output=True, text=True)
            assert run.returncode == 0, f"{cmd}\n{run.stderr}"
            for row in run.stdout.replace(f"{home}/", "").splitlines():
                out(row + "\n", 0.12)
        out("\n", 0.8)
    header = {"version": 2, "width": COLS, "height": ROWS, "env": {"TERM": "xterm-256color"}}
    cast = ROOT / "assets/demo.cast"
    cast.write_text("\n".join(json.dumps(x) for x in [header, *events]) + "\n")
    subprocess.run(["agg", "--theme", "github-dark", "--font-size", "15", "--last-frame-duration", "5",
                    str(cast), str(ROOT / "assets/demo.gif")], check=True, stdout=subprocess.DEVNULL)


if __name__ == "__main__":
    record()
