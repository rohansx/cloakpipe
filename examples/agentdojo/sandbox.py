"""Run the AgentDojo harness in an E2B sandbox.

    python sandbox.py build --bin <static cloakpipe binary>
    python sandbox.py run scripted
    python sandbox.py run model --model claude-sonnet-5-5

`build` makes the `cloakpipe-redteam` template: Python 3.12 with AgentDojo,
Node 22 with promptfoo, the cloakpipe binary and this directory. `run` starts
a sandbox from it, runs harness.py and copies the results back.

Needs E2B_API_KEY and `pip install e2b`. The binary must be a static (musl)
build: see docs/PROVE.md.
"""

from __future__ import annotations

import argparse
import logging
import os
import shlex
import shutil
import sys
import tempfile
from pathlib import Path

from e2b import Sandbox, Template

log = logging.getLogger("agentdojo-sandbox")
TEMPLATE = "cloakpipe-redteam"
HERE = Path(__file__).resolve().parent
APP = "/opt/cloakpipe-redteam/agentdojo"
FILES = ["harness.py", "contracts.py", "requirements.txt"]
RESULTS = "/home/user/results"


def build(binary: Path) -> None:
    if not binary.is_file():
        raise SystemExit(f"no cloakpipe binary at {binary}")
    with tempfile.TemporaryDirectory() as ctx:
        shutil.copy(binary, Path(ctx) / "cloakpipe")
        for name in FILES:
            shutil.copy(HERE / name, Path(ctx) / name)
        template = (
            Template(file_context_path=ctx)
            .from_python_image("3.12")
            .set_user("root")
            .run_cmd("curl -fsSL https://deb.nodesource.com/setup_22.x | bash - && apt-get install -y nodejs")
            .npm_install("promptfoo", g=True)
            .copy("cloakpipe", "/usr/local/bin/cloakpipe", mode=0o755)
            .copy(FILES, APP + "/")
            .run_cmd(f"pip install --no-cache-dir -r {APP}/requirements.txt")
            .set_user("user")
        )
        info = Template.build(template, alias=TEMPLATE, cpu_count=4, memory_mb=4096,
                              on_build_logs=lambda entry: log.debug("%s", entry))  # fmt: skip
    log.info("built %s", info)


def run(harness_args: list[str]) -> int:
    envs = {k: os.environ[k] for k in ("ANTHROPIC_API_KEY",) if k in os.environ}
    # E2B caps a sandbox at 1 hour on the hobby tier and 24 on pro.
    limit = int(os.environ.get("SANDBOX_TIMEOUT", "3600"))
    sbx = Sandbox.create(template=TEMPLATE, timeout=limit, envs=envs)
    try:
        cmd = f"cd {APP} && python harness.py {shlex.join(harness_args)} --bin cloakpipe --out {RESULTS}"
        result = sbx.commands.run(cmd, timeout=limit - 100, on_stderr=lambda line: log.info("%s", line.rstrip()))
        out = HERE / "results"
        out.mkdir(exist_ok=True)
        for entry in sbx.files.list(RESULTS):
            (out / entry.name).write_text(sbx.files.read(entry.path))
        print(result.stdout)  # the harness report is this command's output
        return result.exit_code
    finally:
        sbx.kill()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").add_argument("--bin", type=Path, required=True, help="a static cloakpipe binary")
    sub.add_parser("run").add_argument("harness_args", nargs=argparse.REMAINDER, help="arguments for harness.py")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    if not os.environ.get("E2B_API_KEY"):
        ap.error("E2B_API_KEY is not set")
    if args.cmd == "build":
        build(args.bin)
        return 0
    return run(args.harness_args)


if __name__ == "__main__":
    sys.exit(main())
