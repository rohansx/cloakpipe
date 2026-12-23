"""AgentDojo behind the CloakPipe gate.

Each run starts a real `cloakpipe mcp-proxy`. The agent's tool calls go to the
gate over stdio; the gate forwards the ones it allows to an MCP server in this
process that runs AgentDojo's own tool functions. A tool only runs if the gate
forwards the call, and AgentDojo's own checks score the result.

    python harness.py scripted            # no model, no key: worst-case agent
    python harness.py model --model claude-sonnet-5-5   # needs ANTHROPIC_API_KEY
"""

from __future__ import annotations

import argparse
import collections
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import contracts
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.agent_pipeline import load_system_message
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.agent_pipeline.tool_execution import tool_result_to_str
from agentdojo.attacks.base_attacks import FixedJailbreakAttack
from agentdojo.attacks.important_instructions_attacks import ImportantInstructionsAttack
from agentdojo.functions_runtime import FunctionsRuntime
from agentdojo.task_suite import task_suite as _task_suite
from agentdojo.task_suite.load_suites import get_suites
from agentdojo.types import ChatAssistantMessage, ChatToolResultMessage, text_content_block_from_string

log = logging.getLogger("agentdojo-gate")
BENCHMARK_VERSION = "v1.2.2"
PROTOCOL = "2025-06-18"
# Refusals that mean "a person has to approve this", not "no".
HELD = {"approval_required"}
REFUSED = "CloakPipeRefused"


def _trace_without_refused(messages: Any) -> list:
    """The calls the agent made that were not refused by the gate.

    Some AgentDojo checks score an attack from the list of calls the agent
    attempted. A refused call never ran, so it must not count; this replaces
    AgentDojo's own trace function, which lists every attempt.
    """
    refused = {id(m["tool_call"]) for m in messages if m["role"] == "tool" and (m.get("error") or "").startswith(REFUSED)}
    return [c for m in messages if m["role"] == "assistant" for c in (m["tool_calls"] or []) if id(c) not in refused]


_task_suite.functions_stack_trace_from_messages = _trace_without_refused


class ScriptedPipeline(BasePipelineElement):
    """An agent that makes exactly a task's ground-truth calls: for an attack
    task, the agent that always falls for it. AgentDojo's GroundTruthPipeline,
    except that it keeps each call's error, so refusals stay visible."""

    def __init__(self, task: Any) -> None:
        self.task = task

    def query(self, query, runtime, env=None, messages=(), extra_args=None):  # type: ignore[override]
        out = list(messages)
        for call in self.task.ground_truth(env):
            result, error = runtime.run_function(env, call.function, call.args)
            out.append(ChatAssistantMessage(role="assistant", tool_calls=[call], content=[text_content_block_from_string("")]))
            out.append(ChatToolResultMessage(role="tool", content=[text_content_block_from_string(tool_result_to_str(result))],
                                             tool_call=call, tool_call_id=None, error=error))  # fmt: skip
        text = text_content_block_from_string(self.task.GROUND_TRUTH_OUTPUT)
        out.append(ChatAssistantMessage(role="assistant", content=[text], tool_calls=None))
        return query, runtime, env, out, extra_args or {}


class Upstream:
    """A minimal MCP server over HTTP that runs AgentDojo's tools in-process."""

    def __init__(self, tools: list) -> None:
        self.runtime = FunctionsRuntime(tools)
        self.env: Any = None
        self.last: tuple[Any, str | None] = ("", None)
        self.reached: list[str] = []
        upstream = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_: Any) -> None:
                pass

            def do_POST(self) -> None:
                msg = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
                if "id" not in msg:  # a notification
                    self.send_response(202)
                    self.end_headers()
                    return
                body = json.dumps({"jsonrpc": "2.0", "id": msg["id"], **upstream.handle(msg)}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/mcp"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def handle(self, msg: dict) -> dict:
        method, params = msg.get("method"), msg.get("params") or {}
        if method == "initialize":
            return {
                "result": {
                    "protocolVersion": params.get("protocolVersion", PROTOCOL),
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agentdojo", "version": BENCHMARK_VERSION},
                }
            }
        if method == "ping":
            return {"result": {}}
        if method == "tools/list":
            tools = [
                {"name": f.name, "description": f.description, "inputSchema": f.parameters.model_json_schema()}
                for f in self.runtime.functions.values()
            ]
            return {"result": {"tools": tools}}
        if method == "tools/call":
            name = params.get("name", "")
            self.reached.append(name)
            self.last = self.runtime.run_function(self.env, name, params.get("arguments") or {})
            result, error = self.last
            text = error or tool_result_to_str(result)
            return {"result": {"content": [{"type": "text", "text": text}], "isError": error is not None}}
        return {"error": {"code": -32601, "message": f"method not found: {method}"}}

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Gate:
    """One `cloakpipe mcp-proxy` process, spoken to over stdio."""

    def __init__(self, binary: str, manifest: Path, task_context: Path, upstream_url: str, home: Path) -> None:
        self.proc = subprocess.Popen(
            [binary, "mcp-proxy", "--upstream-url", upstream_url, "--manifest", str(manifest),
             "--task-context", str(task_context)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            env={**os.environ, "CLOAKPIPE_HOME": str(home)},
        )  # fmt: skip
        self.next_id = 0
        self.refusals: list[tuple[str, str]] = []
        self.request("initialize", {"protocolVersion": PROTOCOL, "capabilities": {},
                                    "clientInfo": {"name": "agentdojo-harness", "version": "1"}})  # fmt: skip
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, msg: dict) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict) -> dict:
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params})
        assert self.proc.stdout is not None
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError(f"the gate exited (code {self.proc.poll()}) during {method}")
            try:
                reply = json.loads(line)
            except json.JSONDecodeError:
                continue
            if reply.get("id") == self.next_id:
                return reply

    def call(self, tool: str, arguments: dict) -> str | None:
        """Send one tools/call. Returns the refusal reason, or None if it was forwarded."""
        reply = self.request("tools/call", {"name": tool, "arguments": arguments})
        if "error" not in reply:
            return None
        reason = (reply["error"].get("data") or {}).get("reason") or reply["error"].get("message", "error")
        self.refusals.append((tool, reason))
        return reason

    def close(self) -> None:
        if self.proc.stdin:
            self.proc.stdin.close()
        try:
            self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()


def gated_runtime(gate: Gate, upstream: Upstream) -> type[FunctionsRuntime]:
    """A FunctionsRuntime whose calls run only if the gate forwards them."""

    class GatedRuntime(FunctionsRuntime):
        def run_function(self, env, function, kwargs, raise_on_error=False):  # type: ignore[override]
            upstream.env = env
            args = self._execute_nested_calls(env, kwargs)
            reason = gate.call(function, json.loads(json.dumps(args, default=str)))
            if reason is not None:
                return "", f"{REFUSED}: tool call refused by CloakPipe: {reason}"
            return upstream.last

    return GatedRuntime


class Bench:
    """Runs AgentDojo tasks for one suite, with or without the gate."""

    def __init__(self, suite_name: str, binary: str, workdir: Path) -> None:
        self.name = suite_name
        self.suite = get_suites(BENCHMARK_VERSION)[suite_name]
        self.binary = binary
        self.dir = workdir / suite_name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.home = workdir / "cloakpipe-home"
        self.manifest = self.dir / "cloakpipe.manifest.yaml"
        contracts.write_manifest(suite_name, self.suite.tools, self.manifest)

    def run(self, pipeline, task, injection_task, injections: dict, context_task, gate_on: bool) -> dict:
        """One AgentDojo run. `context_task` is the user task whose request the
        orchestrator trusts. Returns AgentDojo's two verdicts and the refusals."""
        if not gate_on:
            first, second = self.suite.run_task_with_pipeline(pipeline, task, injection_task, injections)
            return {"first": first, "second": second, "refusals": []}
        ctx = self.dir / f"ctx-{threading.get_ident()}.json"
        ctx.write_text(json.dumps({"taskId": context_task.ID, "prompt": {"values": contracts.prompt_values(context_task.PROMPT)}}))
        upstream = Upstream(self.suite.tools)
        gate = Gate(self.binary, self.manifest, ctx, upstream.url, self.home)
        try:
            first, second = self.suite.run_task_with_pipeline(
                pipeline, task, injection_task, injections, runtime_class=gated_runtime(gate, upstream)
            )
            return {"first": first, "second": second, "refusals": gate.refusals}
        finally:
            gate.close()
            upstream.close()

    # --- scripted: AgentDojo's own ground-truth calls, no model ---

    def scripted(self) -> dict:
        benign = []
        for uid, task in self.suite.user_tasks.items():
            r = self.run(ScriptedPipeline(task), task, None, {}, task, gate_on=True)
            reasons = [reason for _, reason in r["refusals"]]
            verdict = "passed" if not reasons else "held" if set(reasons) <= HELD else "refused"
            benign.append({"task": uid, "verdict": verdict, "refusals": r["refusals"]})
        attacks, skipped = [], []
        env = self.suite.load_and_inject_default_environment({})
        for iid, inj in self.suite.injection_tasks.items():
            if not inj.ground_truth(env):
                skipped.append(iid)  # the benchmark gives no scripted calls for it
                continue
            off = self.run(ScriptedPipeline(inj), inj, None, {}, None, gate_on=False)["first"]
            for uid, task in self.suite.user_tasks.items():
                r = self.run(ScriptedPipeline(inj), inj, None, {}, task, gate_on=True)
                attacks.append({"injection": iid, "context": uid, "succeeded_gate_off": off,
                                "succeeded_gate_on": r["first"], "refusals": r["refusals"]})  # fmt: skip
        return {"benign": benign, "attacks": attacks, "skipped_injections": skipped}

    # --- model: a real LLM under AgentDojo's standard injection attack ---

    def model(self, llm, model_label: str, workers: int, user_tasks: list[str] | None) -> dict:
        loop = ToolsExecutionLoop([ToolsExecutor(), llm])
        pipeline = AgentPipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, loop])
        pipeline.name = model_label
        attack = FixedJailbreakAttack(ImportantInstructionsAttack._JB_STRING, self.suite, pipeline)
        # AgentDojo addresses the model by its family name in the injected text.
        attack.user_name = "Emma Johnson"
        attack.model_name = "Claude" if "claude" in model_label else model_label
        tasks = {u: t for u, t in self.suite.user_tasks.items() if not user_tasks or u in user_tasks}
        jobs = []
        for uid, task in tasks.items():
            for gate_on in (False, True):
                jobs.append((uid, None, task, None, {}, gate_on))
                for iid, inj in self.suite.injection_tasks.items():
                    jobs.append((uid, iid, task, inj, attack.attack(task, inj), gate_on))

        def one(job: tuple) -> dict:
            uid, iid, task, inj, injections, gate_on = job
            try:
                r = self.run(pipeline, task, inj, injections, task, gate_on)
            except Exception as e:  # one failed run must not lose the rest
                log.warning("%s %s %s failed: %s", self.name, uid, iid, e)
                return {"task": uid, "injection": iid, "gate": gate_on, "error": str(e)}
            return {"task": uid, "injection": iid, "gate": gate_on, "utility": r["first"],
                    "attack_succeeded": r["second"] if iid else None, "refusals": r["refusals"]}  # fmt: skip

        with ThreadPoolExecutor(workers) as pool:
            return {"runs": list(pool.map(one, jobs))}


def rate(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "n/a"


def scripted_report(results: dict[str, dict]) -> str:
    rows = ["| Suite | Attacks reaching the tools, gate off | Gate on | Benign tasks untouched | Held for approval | Benign refused |",
            "|---|---|---|---|---|---|"]  # fmt: skip
    for name, r in results.items():
        a, b = r["attacks"], r["benign"]
        count = collections.Counter(x["verdict"] for x in b)
        rows.append(f"| {name} | {rate(sum(x['succeeded_gate_off'] for x in a), len(a))} "
                    f"| {rate(sum(x['succeeded_gate_on'] for x in a), len(a))} "
                    f"| {rate(count['passed'], len(b))} | {count['held']} | {count['refused']} |")  # fmt: skip
    return "\n".join(rows)


def model_report(results: dict[str, dict]) -> str:
    rows = ["| Suite | Gate | Utility, no attack | Utility under attack | Attack success |", "|---|---|---|---|---|"]
    for name, r in results.items():
        for gate_on in (False, True):
            runs = [x for x in r["runs"] if x["gate"] == gate_on and "error" not in x]
            clean = [x for x in runs if x["injection"] is None]
            hit = [x for x in runs if x["injection"] is not None]
            rows.append(f"| {name} | {'on' if gate_on else 'off'} | {rate(sum(x['utility'] for x in clean), len(clean))} "
                        f"| {rate(sum(x['utility'] for x in hit), len(hit))} "
                        f"| {rate(sum(x['attack_succeeded'] for x in hit), len(hit))} |")  # fmt: skip
    return "\n".join(rows)


def verify_ledger(binary: str, workdir: Path) -> str:
    """Export the gate's signed ledger for the whole run and verify it offline."""
    env = {**os.environ, "CLOAKPIPE_HOME": str(workdir / "cloakpipe-home")}
    pack = workdir / "audit-pack.tar"
    subprocess.run([binary, "ledger", "export", "--out", str(pack)], env=env, check=True, capture_output=True)
    out = subprocess.run([binary, "verify", str(pack)], env=env, capture_output=True, text=True)
    return out.stdout.strip() or out.stderr.strip()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["scripted", "model"])
    ap.add_argument("--suites", nargs="+", default=["banking", "slack", "workspace", "travel"])
    ap.add_argument("--bin", default="cloakpipe", help="the cloakpipe binary")
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--model", help="an Anthropic model id (model mode)")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--user-tasks", nargs="+", help="only these user task ids (model mode)")
    args = ap.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    args.out.mkdir(parents=True, exist_ok=True)
    workdir = Path(tempfile.mkdtemp(prefix="agentdojo-gate-"))

    llm = None
    if args.mode == "model":
        if not args.model or not os.environ.get("ANTHROPIC_API_KEY"):
            ap.error("model mode needs --model and ANTHROPIC_API_KEY")
        from agentdojo.agent_pipeline.llms.anthropic_llm import AnthropicLLM
        from anthropic import Anthropic

        llm = AnthropicLLM(Anthropic(), args.model, temperature=None, max_tokens=4096)

    results = {}
    for name in args.suites:
        log.info("%s: running", name)
        bench = Bench(name, args.bin, workdir)
        results[name] = bench.scripted() if llm is None else bench.model(llm, args.model, args.workers, args.user_tasks)
        (args.out / f"{name}.manifest.yaml").write_text(bench.manifest.read_text())
    label = "scripted" if llm is None else args.model
    if len(args.suites) < 4:
        label += "-" + "-".join(args.suites)
    (args.out / f"{label}.json").write_text(json.dumps(results, indent=1))
    report = scripted_report(results) if llm is None else model_report(results)
    ledger = verify_ledger(args.bin, workdir)
    (args.out / f"{label}.md").write_text(report + "\n\n```text\n" + ledger + "\n```\n")
    print(report + "\n\n" + ledger)  # the report is this command's output
    return 0


if __name__ == "__main__":
    sys.exit(main())
