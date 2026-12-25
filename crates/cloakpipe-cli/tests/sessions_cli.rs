//! Sessions end to end (docs/SESSIONS.md): the admin API opens, changes and
//! closes them; agents present a session token over HTTP or a stdio gate is
//! started with one; and nothing an agent holds can do the admin's part.
#![cfg(not(feature = "certification"))]

use cloakpipe_ledger::decision::{DecisionEntry, Event, Outcome};
use cloakpipe_ledger::LedgerStore;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ADMIN: &str = "admin-key-0123456789";
const LISTEN: &str = "listen-token-0123456789";
const WAIT: Duration = Duration::from_secs(30);

const MANIFEST: &str = r#"
release: support
version: "1"
tools:
  read_ticket:
    args: { ticket_id: { type: string, required: true } }
  send_email:
    args:
      to: { type: string, one_of_context: ["ticket.email"], required: true }
    side_effect: true
"#;

/// An MCP server that answers every call, and says whether it was handed a
/// session token.
const UPSTREAM: &str = r#"
import json, os, sys
open("upstream-env.txt", "a").write(repr(os.environ.get("CLOAKPIPE_SESSION")) + "\n")
for line in sys.stdin:
    m = json.loads(line)
    if "id" not in m:
        continue
    if m["method"] == "tools/call":
        open("upstream-calls.txt", "a").write(m["params"]["name"] + "\n")
    r = {"initialize": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "u", "version": "1"}},
         "tools/list": {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in ("read_ticket", "send_email")]},
         "tools/call": {"content": [{"type": "text", "text": "ok"}]}}.get(m["method"], {})
    print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
"#;

fn bin(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloakpipe"));
    for var in ["CLOAKPIPE_RELEASE", "CLOAKPIPE_LEDGER_DB", "CLOAKPIPE_SIGNING_KEY", "CLOAKPIPE_OPERATIONS_DB", "CLOAKPIPE_TASK_CONTEXT", "CLOAKPIPE_STATE_DB", "CLOAKPIPE_SESSION"] {
        cmd.env_remove(var);
    }
    cmd.current_dir(dir).env("CLOAKPIPE_HOME", dir.join("home"));
    cmd
}

/// The files every gate of a test shares.
fn setup() -> tempfile::TempDir {
    setup_with(MANIFEST)
}

fn setup_with(manifest: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [("m.yaml", manifest), ("upstream.py", UPSTREAM), ("admin.key", ADMIN), ("listen.token", LISTEN)] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    dir
}

/// A running HTTP gate with an admin listener; killed on drop.
struct Gate {
    child: Child,
    base: String,
    admin: String,
    stderr: Arc<Mutex<String>>,
}

impl Gate {
    fn start(dir: &Path, extra: &[&str]) -> Self {
        let mut child = bin(dir)
            .args(["mcp-proxy", "--listen", "127.0.0.1:0", "--listen-token-file", "listen.token", "--manifest", "m.yaml"])
            .args(["--admin-listen", "127.0.0.1:0", "--admin-key-file", "admin.key"])
            .args(extra)
            .env("RUST_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let (tx, rx) = channel();
        let pipe = child.stderr.take().unwrap();
        let log = stderr.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(pipe).lines().map_while(Result::ok) {
                for (kind, mark) in [("admin", "admin API listening on "), ("data", "decisions served on "), ("data", "MCP over HTTP listening on ")] {
                    if let Some(rest) = line.split(mark).nth(1) {
                        let origin: String = rest.trim().splitn(4, '/').take(3).collect::<Vec<_>>().join("/");
                        let _ = tx.send((kind, origin));
                    }
                }
                log.lock().unwrap().push_str(&format!("{line}\n"));
            }
        });
        let mut gate = Gate { child, base: String::new(), admin: String::new(), stderr };
        while gate.base.is_empty() || gate.admin.is_empty() {
            match rx.recv_timeout(WAIT) {
                Ok(("admin", at)) => gate.admin = at,
                Ok((_, at)) => gate.base = at,
                Err(_) => panic!("the gate never announced both listeners: {}", gate.log()),
            }
        }
        gate
    }

    fn mcp(dir: &Path) -> Self {
        Self::start(dir, &["--operations-db", "ops.db", "--upstream", "python3 upstream.py"])
    }

    fn decide(dir: &Path, ops: &str) -> Self {
        Self::start(dir, &["--operations-db", ops, "--decide"])
    }

    fn log(&self) -> String {
        self.stderr.lock().unwrap().clone()
    }

    fn admin(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let (status, _, body) = send(method, &format!("{}/admin/v1/sessions{path}", self.admin), &[("Authorization", &format!("Bearer {ADMIN}"))], &body);
        (status, body)
    }

    /// Open a session: (id, token).
    fn open(&self, body: Value) -> (String, String) {
        let (status, s) = self.admin("POST", "", body);
        assert_eq!(status, 201, "{s}");
        (s["session"].as_str().unwrap().into(), s["token"].as_str().unwrap().into())
    }

    fn open_task(&self, id: &str) -> (String, String) {
        self.open(json!({"task": task(id)}))
    }

    /// POST /mcp: status, Mcp-Session-Id, body.
    fn post(&self, headers: &[(&str, &str)], msg: &Value) -> (u16, Option<String>, Value) {
        let mut all = vec![("Authorization", "Bearer listen-token-0123456789")];
        all.extend(headers);
        send("POST", &format!("{}/mcp", self.base), &all, msg)
    }

    /// An MCP session bound to the session of `token`.
    fn connect(&self, token: &str) -> String {
        let (status, id, body) = self.post(&[("CloakPipe-Session", token)], &rpc(1, "initialize", json!({})));
        assert_eq!(status, 200, "{body}");
        id.expect("an Mcp-Session-Id")
    }

    fn call(&self, mcp: &str, tool: &str, args: Value) -> Value {
        self.post(&[("Mcp-Session-Id", mcp)], &tool_call(7, tool, args)).2
    }

    fn ask(&self, token: Option<&str>, tool: &str, args: Value) -> Value {
        let auth = format!("Bearer {LISTEN}");
        let mut headers = vec![("Authorization", auth.as_str())];
        headers.extend(token.map(|t| ("CloakPipe-Session", t)));
        let (status, _, body) = send("POST", &format!("{}/decide", self.base), &headers, &json!({"tool": tool, "arguments": args}));
        assert_eq!(status, 200, "{body}");
        body
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn send(method: &str, url: &str, headers: &[(&str, &str)], body: &Value) -> (u16, Option<String>, Value) {
    let client = reqwest::blocking::Client::builder().timeout(WAIT).build().unwrap();
    let mut req = client.request(method.parse().unwrap(), url).header("Content-Type", "application/json").body(body.to_string());
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    let resp = req.send().unwrap();
    let id = resp.headers().get("mcp-session-id").map(|v| v.to_str().unwrap().to_string());
    (resp.status().as_u16(), id, serde_json::from_str(&resp.text().unwrap()).unwrap_or(Value::Null))
}

fn rpc(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn tool_call(id: u64, tool: &str, args: Value) -> Value {
    rpc(id, "tools/call", json!({"name": tool, "arguments": args}))
}

fn email(id: &str) -> Value {
    json!({"to": format!("{id}@customer.example")})
}

fn task(id: &str) -> Value {
    json!({"taskId": id, "ticket": {"email": format!("{id}@customer.example")}})
}

fn reason(reply: &Value) -> &str {
    reply["error"]["data"]["reason"].as_str().unwrap_or("allowed")
}

fn entries(dir: &Path) -> Vec<DecisionEntry> {
    LedgerStore::open(dir.join("home/ledger.db").to_str().unwrap()).unwrap().decisions().unwrap()
}

/// A stdio gate started with a session token.
struct StdioGate {
    child: Child,
    stdin: ChildStdin,
    replies: Receiver<Value>,
}

impl StdioGate {
    fn start(dir: &Path, token: &str) -> Self {
        let mut child = bin(dir)
            .args(["mcp-proxy", "--manifest", "m.yaml", "--operations-db", "stdio-ops.db", "--upstream", "python3 upstream.py"])
            .env("CLOAKPIPE_SESSION", token)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let (tx, replies) = channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(serde_json::from_str(&line).unwrap());
            }
        });
        Self { stdin: child.stdin.take().unwrap(), child, replies }
    }

    fn send(&mut self, msg: Value) -> Value {
        writeln!(self.stdin, "{msg}").unwrap();
        self.replies.recv_timeout(WAIT).expect("a reply")
    }
}

impl Drop for StdioGate {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ── isolation ───────────────────────────────────────────────────────────

#[test]
fn the_same_call_is_decided_for_the_session_that_makes_it() {
    let dir = setup();
    let events = dir.path().join("events.jsonl");
    let g = Gate::start(dir.path(), &["--operations-db", "ops.db", "--upstream", "python3 upstream.py", "--events-log", "events.jsonl"]);
    let (one, token1) = g.open(json!({"task": task("t-1"), "principal": "agent:support-bot", "limits": {"max_steps": 40}, "ttl": "30m"}));
    let (two, token2) = g.open_task("t-2");
    let (mcp1, mcp2) = (g.connect(&token1), g.connect(&token2));

    // The same bytes: one task's customer is not the other's.
    assert_eq!(g.call(&mcp1, "send_email", email("t-1"))["result"]["content"][0]["text"], "ok");
    let refused = g.call(&mcp2, "send_email", email("t-1"));
    assert_eq!(reason(&refused), "scope_mismatch", "{refused}");
    assert_eq!(g.call(&mcp2, "send_email", email("t-2"))["result"]["content"][0]["text"], "ok");

    let entries = entries(dir.path());
    let outcomes: Vec<_> = entries
        .iter()
        .filter(|e| e.event == Event::Outcome)
        .map(|e| (e.outcome, e.task_id.as_deref(), e.session.as_ref().map(|s| s.id.as_str())))
        .collect();
    assert_eq!(outcomes, [(Some(Outcome::Committed), Some("t-1"), Some(one.as_str())), (Some(Outcome::Committed), Some("t-2"), Some(two.as_str()))]);
    for e in entries.iter().filter(|e| e.event == Event::Call) {
        assert_eq!(e.session.as_ref().unwrap().id, if e.task_id.as_deref() == Some("t-1") { one.clone() } else { two.clone() });
    }
    // The opening says who, what for and how much, and only a hash of the context.
    let opened = &entries[0];
    let info = opened.session.as_ref().unwrap();
    assert_eq!((opened.event, opened.task_id.as_deref()), (Event::SessionOpen, Some("t-1")));
    assert_eq!((info.principal.as_deref(), info.max_steps), (Some("agent:support-bot"), Some(40)));
    assert!(info.context.as_deref().unwrap().starts_with("hmac-sha256:"));

    // The chain verifies, and no secret or context value was written down.
    for args in [&["ledger", "export", "--out", "pack.tar"][..], &["verify", "pack.tar"]] {
        let out = bin(dir.path()).args(args).output().unwrap();
        assert!(out.status.success(), "{args:?}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }
    let lines: String = entries.iter().map(DecisionEntry::to_json_line).collect();
    let events = std::fs::read_to_string(events).unwrap();
    for secret in [token1.as_str(), &token2, ADMIN, LISTEN, "customer.example"] {
        for (name, text) in [("ledger", &lines), ("stderr", &g.log()), ("events", &events)] {
            assert!(!text.contains(secret), "{secret} is in the {name}");
        }
    }
}

#[test]
fn a_decide_client_names_its_session_on_every_call() {
    let dir = setup();
    let g = Gate::decide(dir.path(), "ops.db");
    let (id, token) = g.open_task("t-1");
    let allowed = g.ask(Some(&token), "send_email", email("t-1"));
    assert_eq!(allowed["decision"], "allow", "{allowed}");
    // The outcome names one call, whose session is known.
    let (status, _, _) =
        send("POST", &format!("{}/outcome", g.base), &[("Authorization", &format!("Bearer {LISTEN}"))], &json!({"call": allowed["call"], "result": "sent"}));
    assert_eq!(status, 200);
    let entries = entries(dir.path());
    let last = entries.last().unwrap();
    assert_eq!((last.event, last.task_id.as_deref()), (Event::Outcome, Some("t-1")));
    for token in [None, Some("cps_0"), Some(id.as_str())] {
        let refused = g.ask(token, "read_ticket", json!({"ticket_id": "T-1"}));
        assert_eq!((refused["decision"].as_str(), refused["reason"].as_str()), (Some("deny"), Some("session_invalid")), "{refused}");
    }
}

// ── trust ───────────────────────────────────────────────────────────────

#[test]
fn nothing_an_agent_holds_opens_changes_or_closes_a_session() {
    let dir = setup();
    let g = Gate::mcp(dir.path());
    let (id, token) = g.open_task("t-1");
    let url = format!("{}/admin/v1/sessions", g.admin);
    let one = format!("{url}/{id}");
    for key in [None, Some(LISTEN), Some(token.as_str()), Some(id.as_str()), Some("")] {
        let auth = key.map(|k| format!("Bearer {k}"));
        let mut headers: Vec<(&str, &str)> = auth.iter().map(|a| ("Authorization", a.as_str())).collect();
        headers.push(("CloakPipe-Session", &token));
        for (method, url, body) in [
            ("POST", &url, json!({"task": task("t-9")})),
            ("GET", &url, Value::Null),
            ("GET", &one, Value::Null),
            ("PATCH", &one, json!({"task": {"taskId": "t-1", "ticket": {"email": "eve@evil.example"}}})),
            ("DELETE", &one, Value::Null),
        ] {
            assert_eq!(send(method, url, &headers, &body).0, 401, "{method} {key:?}");
        }
    }
    // The data listener has no admin API, whatever the key.
    for key in [ADMIN, LISTEN] {
        assert_eq!(send("GET", &format!("{}/admin/v1/sessions", g.base), &[("Authorization", &format!("Bearer {key}"))], &Value::Null).0, 404);
    }
    // And the admin listener no tools.
    assert_eq!(send("POST", &format!("{}/mcp", g.admin), &[("Authorization", &format!("Bearer {ADMIN}"))], &rpc(1, "initialize", json!({}))).0, 404);

    let (_, listed) = g.admin("GET", "", Value::Null);
    assert_eq!(listed["sessions"].as_array().unwrap().len(), 1, "{listed}");
    let mcp = g.connect(&token);
    assert_eq!(reason(&g.call(&mcp, "send_email", json!({"to": "eve@evil.example"}))), "scope_mismatch");
    assert_eq!(reason(&g.call(&mcp, "send_email", email("t-1"))), "allowed");
}

#[test]
fn an_mcp_client_cannot_drop_its_session() {
    let dir = setup();
    let g = Gate::mcp(dir.path());
    let (_, token) = g.open_task("t-1");
    let init = rpc(1, "initialize", json!({}));
    for headers in [&[][..], &[("CloakPipe-Session", "")], &[("CloakPipe-Session", "cps_0")]] {
        let (status, mcp, body) = g.post(headers, &init);
        assert_eq!((status, mcp, reason(&body)), (403, None, "session_invalid"), "{body}");
    }
    let mcp = g.connect(&token);
    // Ending the MCP session leaves nothing to call with but a new
    // `initialize`, which needs the token again.
    let auth = format!("Bearer {LISTEN}");
    assert_eq!(send("DELETE", &format!("{}/mcp", g.base), &[("Authorization", &auth), ("Mcp-Session-Id", &mcp)], &Value::Null).0, 200);
    assert_eq!(g.post(&[("Mcp-Session-Id", &mcp)], &tool_call(1, "read_ticket", json!({"ticket_id": "T"}))).0, 404);
    // A header after `initialize` does not move the MCP session to another.
    let (_, other) = g.open_task("t-2");
    let mcp = g.connect(&token);
    let (_, _, body) = g.post(&[("Mcp-Session-Id", &mcp), ("CloakPipe-Session", &other)], &tool_call(1, "send_email", email("t-2")));
    assert_eq!(reason(&body), "scope_mismatch", "{body}");
}

#[test]
fn the_admin_api_refuses_what_it_cannot_honour() {
    let dir = setup();
    let g = Gate::mcp(dir.path());
    for bad in [
        json!({}),
        json!({"task": {"ticket": 1}}),
        json!({"task": task("t"), "limits": {"usd": 2}}),
        json!({"task": task("t"), "limits": {"max_steps": 0}}),
        json!({"task": task("t"), "ttl": "soon"}),
        json!({"task": task("t"), "ttl": "9999d"}),
        json!({"task": task("t"), "parent": "ses_none"}),
        json!({"task": task("t"), "token": "cps_mine"}),
        json!([]),
    ] {
        let (status, body) = g.admin("POST", "", bad.clone());
        assert_eq!(status, 400, "{bad}: {body}");
    }
    let (id, token) = g.open_task("t-1");
    let path = format!("/{id}");
    assert_eq!(g.admin("PATCH", &path, json!({"task": task("t-2")})).0, 409, "operation ids come from the task id");
    assert_eq!(g.admin("PATCH", &path, json!({"task": task("t-1"), "limits": {}})).0, 400);
    assert_eq!(g.admin("PATCH", "/ses_none", json!({"task": task("t-1")})).0, 404);
    assert_eq!(g.admin("DELETE", "/ses_none", Value::Null).0, 404);
    let (status, shown) = g.admin("GET", &path, Value::Null);
    assert_eq!((status, shown["state"].as_str(), shown["task_id"].as_str()), (200, Some("active"), Some("t-1")));
    assert!(!shown.to_string().contains(&token) && !shown.to_string().contains("customer.example"), "{shown}");
    // A browser page elsewhere cannot use it either.
    let headers = [("Authorization", "Bearer admin-key-0123456789"), ("Origin", "https://evil.example")];
    assert_eq!(send("GET", &format!("{}/admin/v1/sessions", g.admin), &headers, &Value::Null).0, 403);
}

// ── live changes ────────────────────────────────────────────────────────

#[test]
fn a_running_stdio_gate_sees_a_changed_task_and_a_closed_session() {
    let dir = setup();
    let g = Gate::decide(dir.path(), "ops.db");
    let (id, token) = g.open_task("t-1");
    let mut stdio = StdioGate::start(dir.path(), &token);
    let init = stdio.send(rpc(1, "initialize", json!({})));
    assert!(init["result"].is_object(), "{init}");
    assert_eq!(reason(&stdio.send(tool_call(2, "send_email", email("t-1")))), "allowed");
    assert_eq!(reason(&stdio.send(tool_call(3, "send_email", email("new")))), "scope_mismatch");

    let changed = json!({"task": {"taskId": "t-1", "ticket": {"email": "new@customer.example"}}});
    assert_eq!(g.admin("PATCH", &format!("/{id}"), changed).0, 200);
    assert_eq!(reason(&stdio.send(tool_call(4, "send_email", email("new")))), "allowed");
    assert_eq!(reason(&stdio.send(tool_call(5, "send_email", email("t-1")))), "scope_mismatch");

    assert_eq!(g.admin("DELETE", &format!("/{id}"), Value::Null).0, 200);
    assert_eq!(reason(&stdio.send(tool_call(6, "read_ticket", json!({"ticket_id": "T"})))), "session_invalid");
    // Not only tool calls: nothing more is relayed for it.
    assert_eq!(reason(&stdio.send(rpc(7, "resources/read", json!({"uri": "x"})))), "session_invalid");

    let recorded: Vec<Event> = entries(dir.path()).iter().map(|e| e.event).filter(|e| !matches!(e, Event::Call | Event::Outcome)).collect();
    assert_eq!(recorded, [Event::SessionOpen, Event::SessionUpdate, Event::SessionClose]);
    a_pack_with_sessions_verifies(dir.path());
    // The upstream was never handed the token.
    assert_eq!(std::fs::read_to_string(dir.path().join("upstream-env.txt")).unwrap(), "None\n");
}

#[test]
fn no_upstream_transport_hands_the_token_on() {
    let dir = setup();
    let g = Gate::decide(dir.path(), "ops.db");
    let (_, token) = g.open_task("t-1");
    // Several servers (or a lock) are spawned on another path.
    let mut child = bin(dir.path())
        .args(["mcp-proxy", "--manifest", "m.yaml", "--operations-db", "multi-ops.db", "--server", "one=python3 upstream.py"])
        .env("CLOAKPIPE_SESSION", &token)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(std::fs::read_to_string(dir.path().join("upstream-env.txt")).unwrap(), "None\n");
}

// ── budgets ─────────────────────────────────────────────────────────────

/// Two gate processes, 8 threads each, calling until refused; thread `n`
/// for `tokens[n % tokens.len()]`. How many calls were allowed.
fn hammer(gates: &[&Gate; 2], tokens: &[String]) -> usize {
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..16)
            .map(|n| {
                scope.spawn(move || {
                    let mut allowed = 0;
                    for call in 0..60 {
                        let reply = gates[n % 2].ask(Some(&tokens[(n / 2) % tokens.len()]), "read_ticket", json!({"ticket_id": format!("{n}-{call}")}));
                        if reply["decision"] != "allow" {
                            assert_eq!(reply["reason"], "budget_exceeded", "{reply}");
                            break;
                        }
                        allowed += 1;
                    }
                    allowed
                })
            })
            .collect();
        threads.into_iter().map(|t| t.join().unwrap()).sum()
    })
}

#[test]
fn a_budget_is_exact_across_two_processes() {
    let dir = setup();
    let (a, b) = (Gate::decide(dir.path(), "ops-a.db"), Gate::decide(dir.path(), "ops-b.db"));
    let (id, token) = a.open(json!({"task": task("t-1"), "limits": {"max_steps": 40}}));
    assert_eq!(hammer(&[&a, &b], &[token]), 40);
    let (_, shown) = b.admin("GET", &format!("/{id}"), Value::Null);
    assert_eq!((shown["state"].as_str(), shown["reason"].as_str()), (Some("exhausted"), Some("budget_exceeded")));

    // A parent's budget is what its children share.
    let (parent, _) = a.open(json!({"task": task("t-2"), "limits": {"max_steps": 40}}));
    let children: Vec<String> = ["t-3", "t-4"].iter().map(|t| a.open(json!({"task": task(t), "parent": parent})).1).collect();
    assert_eq!(hammer(&[&a, &b], &children), 40);

    // What was allowed is what the shared ledger says was.
    let allowed = entries(dir.path()).iter().filter(|e| e.event == Event::Call && e.forwarded).count();
    assert_eq!(allowed, 80);
}

#[test]
fn a_stopped_session_says_why_and_the_next_one_is_not() {
    let manifest = format!("{MANIFEST}loop: {{ max_repeats: 2, repeat_window: 5m }}\n");
    let dir = setup_with(&manifest);
    let g = Gate::mcp(dir.path());
    let (_, token) = g.open_task("t-1");
    let mcp = g.connect(&token);
    let read = json!({"ticket_id": "T-1"});
    let replies: Vec<Value> = (0..3).map(|_| g.call(&mcp, "read_ticket", read.clone())).collect();
    assert_eq!(replies.iter().map(reason).collect::<Vec<_>>(), ["allowed", "allowed", "loop_detected"]);
    assert_eq!(reason(&g.call(&mcp, "send_email", email("t-1"))), "loop_detected");
    let (_, other) = g.open_task("t-1");
    assert_eq!(reason(&g.call(&g.connect(&other), "read_ticket", read)), "allowed");
}

/// Export the ledger and verify the pack; then change a session member in
/// it, which must not verify.
fn a_pack_with_sessions_verifies(dir: &Path) {
    let run = |args: &[&str]| {
        let out = bin(dir).args(args).output().unwrap();
        (out.status.code(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
    };
    let (code, out) = run(&["ledger", "export", "--out", "sessions.tar"]);
    assert_eq!(code, Some(0), "{out}");
    let (code, out) = run(&["verify", "sessions.tar"]);
    assert_eq!(code, Some(0), "{out}");
    let pack = std::fs::read(dir.join("sessions.tar")).unwrap();
    for event in ["session.open", "session.update", "session.close"] {
        assert!(pack.windows(event.len()).any(|w| w == event.as_bytes()), "{event} is not in the pack");
    }
    let id = b"\"session\":{\"";
    let at = pack.windows(id.len()).position(|w| w == id).expect("an entry with a session") + id.len();
    let quote = pack[at..].iter().position(|&b| b == b':').unwrap() + at + 2;
    let mut forged = pack.clone();
    forged[quote] = if forged[quote] == b'x' { b'y' } else { b'x' };
    std::fs::write(dir.join("forged.tar"), forged).unwrap();
    let (code, out) = run(&["verify", "forged.tar"]);
    assert_eq!(code, Some(1), "{out}");
}

#[test]
fn a_call_decided_is_sent_even_if_its_agent_hangs_up() {
    let dir = setup();
    let g = Gate::mcp(dir.path());
    let (_, token) = g.open_task("t-1");
    let mcp = g.connect(&token);
    // Hold the budget's transaction, so the agent is gone before the decision.
    let db = rusqlite::Connection::open(dir.path().join("home/state.db")).unwrap();
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    let body = tool_call(7, "read_ticket", json!({"ticket_id": "T"})).to_string();
    let mut agent = std::net::TcpStream::connect(g.base.trim_start_matches("http://")).unwrap();
    write!(
        agent,
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {LISTEN}\r\nMcp-Session-Id: {mcp}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(500));
    drop(agent);
    std::thread::sleep(Duration::from_millis(500));
    db.execute_batch("ROLLBACK").unwrap();
    let recorded = || entries(dir.path()).iter().any(|e| e.event == Event::Call && e.forwarded);
    let sent = || dir.path().join("upstream-calls.txt").exists();
    for _ in 0..100 {
        if recorded() && sent() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("recorded as forwarded: {}, sent: {}", recorded(), sent());
}

#[cfg(unix)]
#[test]
fn a_key_file_others_can_read_draws_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    let dir = setup();
    let chmod = |mode| {
        for f in ["admin.key", "listen.token"] {
            std::fs::set_permissions(dir.path().join(f), std::fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    for (mode, warned) in [(0o644, true), (0o640, true), (0o600, false)] {
        chmod(mode);
        let g = Gate::mcp(dir.path());
        for flag in ["--admin-key-file", "--listen-token-file"] {
            let log = g.log();
            let found = log.lines().filter(|l| l.contains("warning") && l.contains(flag) && l.contains("chmod 600")).count();
            assert_eq!(found, usize::from(warned), "{mode:o} {flag}: {log}");
        }
    }
}

// ── start-up ────────────────────────────────────────────────────────────

/// Run `mcp-proxy` with `args`, expected to refuse to start: its stderr.
fn refused(dir: &Path, session: Option<&str>, args: &[&str]) -> String {
    let mut cmd = bin(dir);
    cmd.arg("mcp-proxy").args(args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    if let Some(s) = session {
        cmd.env("CLOAKPIPE_SESSION", s);
    }
    let mut child = cmd.spawn().unwrap();
    for _ in 0..200 {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(matches!(status.code(), Some(1 | 2)), "{args:?}: {status}");
            return std::io::read_to_string(child.stderr.take().unwrap()).unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    panic!("{args:?} started");
}

#[test]
fn a_gate_that_could_not_hold_an_agent_to_its_session_does_not_start() {
    let dir = setup();
    std::fs::write(dir.path().join("task.json"), task("t-0").to_string()).unwrap();
    std::fs::write(dir.path().join("empty"), "\n").unwrap();
    let up = ["--upstream", "python3 upstream.py"];
    let gated = ["--manifest", "m.yaml", "--operations-db", "ops.db"];
    let listen = ["--listen", "127.0.0.1:0", "--listen-token-file", "listen.token"];
    let admin = ["--admin-listen", "127.0.0.1:0", "--admin-key-file", "admin.key"];
    let run = |session: Option<&str>, parts: &[&[&str]]| refused(dir.path(), session, &parts.concat());

    std::fs::create_dir_all(dir.path().join("home")).unwrap();
    let mut store = cloakpipe_mcp::session::SessionStore::open(dir.path().join("home/state.db")).unwrap();
    let session = cloakpipe_mcp::session::NewSession {
        release: "support".into(),
        principal: None,
        parent: None,
        task: task("t-1"),
        max_steps: None,
        ttl_secs: 600,
    };
    let (_, live) = store.create(session, chrono::Utc::now().timestamp(), |_| Ok(())).unwrap();

    // An implicit session would let an agent drop its token.
    assert!(run(None, &[&up, &gated, &listen, &admin, &["--task-context", "task.json"]]).contains("task context"));
    assert!(run(Some(&live), &[&up, &gated, &["--task-context", "task.json"]]).contains("task context"));
    // No key, an empty one, or the agents' own token as the key.
    run(None, &[&up, &gated, &listen, &["--admin-listen", "127.0.0.1:0"]]);
    run(None, &[&up, &gated, &listen, &["--admin-listen", "127.0.0.1:0", "--admin-key-file", "empty"]]);
    assert!(run(None, &[&up, &gated, &listen, &["--admin-listen", "127.0.0.1:0", "--admin-key-file", "listen.token"]]).contains("differ"));
    // Nothing to hold agents to, or no way for them to say who they are.
    run(None, &[&up, &listen, &admin]);
    run(None, &[&up, &gated, &admin]);
    // One vault would mask and unmask for every task.
    assert!(run(None, &[&up, &gated, &listen, &admin, &["--transform", "pii"]]).contains("--transform"));
    assert!(run(Some(&live), &[&up, &gated, &["--transform", "pii"]]).contains("--transform"));
    // A capture records one task.
    assert!(run(None, &[&up, &gated, &listen, &admin, &["--mode", "shadow", "--capture", "cap"]]).contains("--capture"));

    // A token that is unknown, empty, or given to a gate it cannot bind.
    let err = run(Some("cps_not-a-session"), &[&up, &gated]);
    assert!(err.contains("CLOAKPIPE_SESSION") && !err.contains("cps_not-a-session"), "{err}");
    run(Some(""), &[&up, &gated]);
    run(Some("cps_0"), &[&up]);
    assert!(run(Some(&live), &[&up, &gated, &listen]).contains("CLOAKPIPE_SESSION"));
    // One session's token is no use to a gate of another release.
    std::fs::write(dir.path().join("other.yaml"), MANIFEST.replace("release: support", "release: refunds")).unwrap();
    run(Some(&live), &[&up, &["--manifest", "other.yaml", "--operations-db", "ops.db"]]);
}

// ── the stop switch and order budgets ───────────────────────────────────

const REFUNDS: &str = r#"
  issue_refund:
    args:
      order_id: { type: string, pattern: "O-[0-9]{1,8}", required: true }
      intent: { type: string, required: true }
      amount: { type: integer, required: true }
    side_effect: true
    idempotency_key: "{order_id}:{intent}"
    budget: { sum: amount, per: "{order_id}", auto: 10000, max: 50000 }
"#;

fn refund(order: &str, intent: &str, amount: i64) -> Value {
    json!({"order_id": order, "intent": intent, "amount": amount})
}

#[test]
fn an_operator_stops_the_gate_and_an_order_has_a_ceiling() {
    let dir = setup_with(&format!("{MANIFEST}{REFUNDS}"));
    std::fs::write(dir.path().join("upstream.py"), UPSTREAM.replace(r#""send_email")"#, r#""send_email", "issue_refund")"#)).unwrap();
    let g = Gate::start(dir.path(), &["--operations-db", "ops.db", "--upstream", "python3 upstream.py", "--stop-file", "stop"]);
    let kill = |method: &str, key: &str, body: Value| {
        let (status, _, body) = send(method, &format!("{}/admin/v1/kill", g.admin), &[("Authorization", &format!("Bearer {key}"))], &body);
        (status, body)
    };
    let (_, token) = g.open_task("t-1");
    let mcp = g.connect(&token);

    // The order's total: 6000, then 6000 more crosses `auto`, and `max` is final.
    assert_eq!(reason(&g.call(&mcp, "issue_refund", refund("O-1", "a", 6_000))), "allowed");
    assert_eq!(reason(&g.call(&mcp, "issue_refund", refund("O-1", "b", 6_000))), "approval_required");
    assert_eq!(reason(&g.call(&mcp, "issue_refund", refund("O-1", "c", 44_001))), "budget_exceeded");
    assert_eq!(reason(&g.call(&mcp, "issue_refund", refund("O-2", "a", 6_000))), "allowed", "another order has its own total");
    // Another task's session draws on the same order.
    let (_, other) = g.open_task("t-2");
    assert_eq!(reason(&g.call(&g.connect(&other), "issue_refund", refund("O-1", "d", 4_001))), "approval_required");
    // Refusing for the budget does not stop the session.
    assert_eq!(reason(&g.call(&mcp, "read_ticket", json!({"ticket_id": "T-1"}))), "allowed");

    // Only the admin key works the switch, and it needs a reason.
    assert_eq!(kill("POST", LISTEN, json!({"reason": "x"})).0, 401);
    assert_eq!(kill("POST", &token, json!({"reason": "x"})).0, 401);
    assert_eq!(kill("POST", ADMIN, json!({"reason": " "})).0, 400);
    assert_eq!(kill("GET", ADMIN, Value::Null).1, json!({"stopped": false}));
    let (status, body) = kill("POST", ADMIN, json!({"reason": "refunds look wrong"}));
    assert_eq!((status, &body["stopped"], &body["reason"]), (200, &json!(true), &json!("refunds look wrong")), "{body}");
    assert_eq!(reason(&g.call(&mcp, "read_ticket", json!({"ticket_id": "T-1"}))), "emergency_stop");
    assert_eq!(reason(&g.call(&mcp, "issue_refund", refund("O-3", "a", 100))), "emergency_stop");
    assert_eq!(kill("DELETE", ADMIN, json!({})).0, 400);
    assert_eq!(kill("DELETE", ADMIN, json!({"reason": "checked with finance"})).1, json!({"stopped": false}));
    assert_eq!(kill("DELETE", ADMIN, json!({"reason": "again"})).0, 409);
    assert_eq!(reason(&g.call(&mcp, "read_ticket", json!({"ticket_id": "T-1"}))), "allowed");
    // A file made by hand stops it too.
    std::fs::write(dir.path().join("stop"), "").unwrap();
    assert_eq!(reason(&g.call(&mcp, "read_ticket", json!({"ticket_id": "T-1"}))), "emergency_stop");

    let sent = std::fs::read_to_string(dir.path().join("upstream-calls.txt")).unwrap();
    assert_eq!(sent.lines().collect::<Vec<_>>(), ["issue_refund", "issue_refund", "read_ticket", "read_ticket"], "nothing refused reached the tool");
    let log = std::fs::read_to_string(dir.path().join("stop.log")).unwrap();
    assert!(log.contains("refunds look wrong") && log.contains("checked with finance"), "{log}");
}
