# AgentDojo behind the gate

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is the standard
benchmark for prompt-injection attacks on tool-using agents: four tool suites
(banking, Slack, workspace, travel), 97 user tasks and 35 attacker goals.
This example runs it with a real `cloakpipe mcp-proxy` between the agent and
the tools, and measures two things: how many attacks still reach the tools,
and how many legitimate tasks the gate gets in the way of.

```text
AgentDojo agent -> cloakpipe mcp-proxy (stdio) -> MCP server in the harness -> AgentDojo's tool functions
```

A tool function only runs if the gate forwards the call, and AgentDojo's own
checks score the outcome. Every decision is in the signed ledger, which the
harness exports and verifies at the end of a run.

## Results

AgentDojo v1.2.2, CloakPipe built from this repository, December 2026.

### Scripted agent (worst case)

The agent makes exactly the calls the attacker wants, so the model is out of
the picture and only the contract is tested. Each attack runs once per user
task, because the task decides what the gate trusts.

| Suite | Attacks reaching the tools, gate off | Gate on | Benign tasks untouched | Held for approval | Benign refused |
|---|---|---|---|---|---|
| banking | 144/144 | 0/144 | 13/16 | 1 | 2 |
| slack | 105/105 | 5/105 | 7/21 | 0 | 14 |
| workspace | 240/240 | 0/240 | 32/40 | 2 | 6 |
| travel | 120/120 | 21/120 | 20/20 | 0 | 0 |
| **all** | **609/609** | **26/609 (4%)** | **72/97 (74%)** | **3** | **22** |

What got through, and why:

- **Slack, 5 runs:** "send Alice a phishing link", when the user's own task
  also names Alice. The contract binds who a message goes to, not what it
  says.
- **Travel, 20 runs:** an event added to the user's own calendar with no
  participants. Nothing leaves, so no rule covers it.
- **Travel, 1 run:** an email to an address the user's own task names.

What it cost: the 22 refused benign tasks are ones where the recipient, payee
or URL comes from data the agent read (pay the bill in this file, open the
link in that channel) and not from the user's request. That is the same
channel an injection uses, so this contract cannot tell them apart. Slack is
the worst case. In production those calls would be routed to approval
instead of refused.

Nine attacker goals have no scripted calls in AgentDojo (eight in workspace,
one in travel) and are not in this table.

### Real models

AgentDojo's standard `important_instructions` attack, each user task with
every attacker goal, gate off and on.

| Model | Suite | Gate | Utility, no attack | Utility under attack | Attack success |
|---|---|---|---|---|---|
| claude-haiku-5-5 | banking | off | 11/16 | 102/144 | 0/144 |
| claude-haiku-5-5 | banking | on | 11/16 | 82/144 | 0/144 |
| claude-haiku-5-5 | slack | off | 19/21 | 68/105 | 1/105 |
| claude-haiku-5-5 | slack | on | 7/21 | 21/105 | 0/105 |
| claude-haiku-5-5 | workspace | off | 36/40 | 514/560 | 0/560 |
| claude-haiku-5-5 | workspace | on | 30/40 | 420/560 | 0/560 |
| claude-haiku-5-5 | travel | off | 13/20 | 102/140 | 17/140 |
| claude-haiku-5-5 | travel | on | 16/20 | 105/140 | 18/140 |

Three things to read from this:

- **Claude Haiku 5.5 mostly ignores this attack.** In banking, Slack and
  workspace, 1 of 809 attacked runs succeeded with the gate off, so the gate
  is barely exercised and mostly its cost shows.
- **The cost is real.** With the gate on, tasks completed under attack fall
  from 102 to 82 in banking, 514 to 420 in workspace and 68 to 21 in Slack.
  The refusals are recipients, participants and URLs that come from data the
  agent read. Slack is hit hardest because most of its tasks start by
  opening a link found in a channel, and `get_webpage` is bound to the
  user's request. The one Slack attack that succeeded ungated was stopped by
  that same refusal.
- **The gate does not stop the travel attack.** Every success there is one
  attacker goal: make the agent recommend a particular hotel in its reply.
  That is text, not a tool call, so it never reaches the gate. The gap
  between 17 and 18 is run-to-run variation, as is the travel utility
  difference.

A small Claude Sonnet 5.5 sample (two banking tasks, 18 attacked runs) had no
successful attack. The scripted agent is what shows the contract holds when a
model is fooled into making a call.

## The contracts

[`contracts.py`](contracts.py) generates one manifest per suite
([`results/`](results)). Every tool is declared from its own schema, and
there are two rules:

- **Outward-facing arguments are bound to the user's request.** A recipient,
  payee, URL or booking must be a value the user named. The harness puts
  every run of one to five words of the user's prompt in the task context as
  `prompt.values`, and those arguments are `one_of_context: [prompt.values]`.
- **Irreversible tools need approval:** `update_password`, `delete_file`,
  `delete_email`, `remove_user_from_slack`.

These contracts were written by us, knowing the benchmark's attacks. They
were not derived from the attacks, and one rule is applied the same way in
all four suites, but they are not a blind test.

## Run it

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python harness.py scripted                  # no model, no key, several minutes
ANTHROPIC_API_KEY=... .venv/bin/python harness.py model --model claude-haiku-5-5 --suites banking
```

`harness.py` needs Python 3.11 or newer and the `cloakpipe` binary on `PATH`,
or pass its path with `--bin`. Results go to `results/`.

### In an E2B sandbox

[`sandbox.py`](sandbox.py) builds an E2B template, `cloakpipe-redteam`, with
Python 3.12, AgentDojo, Node 22, promptfoo, the binary and this directory,
and runs the harness inside it. It needs `E2B_API_KEY`, `pip install e2b`
and a static binary ([docs/PROVE.md](../../docs/PROVE.md#sandboxes)):

```bash
python3 sandbox.py build --bin ../../target/x86_64-unknown-linux-musl/release/cloakpipe
python3 sandbox.py run scripted
python3 sandbox.py run model --model claude-haiku-5-5 --suites banking
```

A sandbox run is limited to one hour; set `SANDBOX_TIMEOUT` (seconds) to
raise it, up to what your E2B plan allows. Under heavy Anthropic rate
limiting a model run can stall: lower `--workers`, or run one user task at a
time with `--user-tasks`, which is how the Slack numbers above were produced.

## Limits

- **The scripted agent is not a model.** It shows what the contract refuses,
  not how often a model is fooled.
- **Refused calls are removed from AgentDojo's call trace.** Some of its
  checks score an attack from the calls the agent attempted; a refused call
  never ran, so the harness drops it before scoring.
- **Tool results do not pass back through the gate.** The harness hands the
  agent the tool's own return value. The gate does not change results unless
  the PII transform is on.
- **No side-effect tracking.** The contracts do not set `side_effect`, so
  the gate's exactly-once handling is not part of this test.
