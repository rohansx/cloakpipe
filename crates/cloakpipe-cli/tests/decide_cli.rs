//! `cloakpipe mcp-proxy --listen ADDR --decide`: the gate decides an agent
//! framework's own tool calls (no MCP server behind it). `POST /decide` gets
//! the same decision a `tools/call` would; `POST /outcome` records what the
//! framework's tool returned; a call left without an outcome is `unknown`
//! at shutdown. The support-agent example's manifest and task context.
#![cfg(not(feature = "certification"))]

use serde_json::{json, Value};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloakpipe"));
    for var in [
        "CLOAKPIPE_RELEASE",
        "CLOAKPIPE_LEDGER_DB",
        "CLOAKPIPE_SIGNING_KEY",
        "CLOAKPIPE_OPERATIONS_DB",
        "CLOAKPIPE_TASK_CONTEXT",
        "CLOAKPIPE_STATE_DB",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn example(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/support-agent")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

/// A running `--decide` listener; killed on drop.
struct Decider {
    child: Child,
    base: String,
    stderr: Arc<Mutex<String>>,
}

impl Decider {
    fn start(dir: &Path, extra: &[&str]) -> Self {
        let mut child = bin()
            .current_dir(dir)
            .args(["mcp-proxy", "--listen", "127.0.0.1:0", "--decide"])
            .args([
                "--manifest",
                &example("cloakpipe.manifest.yaml"),
                "--task-context",
                &example("task-context.json"),
            ])
            .args(["--operations-db", &dir.join("ops.db").to_string_lossy()])
            .args(extra)
            .env("CLOAKPIPE_HOME", dir.join("home"))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let (tx, rx) = std::sync::mpsc::channel();
        {
            let stderr = stderr.clone();
            let pipe = child.stderr.take().unwrap();
            std::thread::spawn(move || {
                for line in BufReader::new(pipe).lines() {
                    let Ok(line) = line else { break };
                    if let Some(rest) = line.split("decisions served on ").nth(1) {
                        let _ = tx.send(rest.split("/decide").next().unwrap().trim().to_string());
                    }
                    stderr.lock().unwrap().push_str(&format!("{line}\n"));
                }
            });
        }
        let base = match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(base) => base,
            Err(_) => {
                let _ = child.kill();
                panic!(
                    "the decider never announced its address: {}",
                    stderr.lock().unwrap()
                );
            }
        };
        Self {
            child,
            base,
            stderr,
        }
    }

    fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.post_raw(path, body.to_string(), &[])
    }

    fn post_raw(&self, path: &str, body: String, headers: &[(&str, &str)]) -> (u16, Value) {
        let mut req = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap()
            .post(format!("{}{path}", self.base))
            .header("Content-Type", "application/json")
            .body(body);
        for (name, value) in headers {
            req = req.header(*name, *value);
        }
        let resp = req.send().unwrap();
        let status = resp.status().as_u16();
        (
            status,
            serde_json::from_str(&resp.text().unwrap()).unwrap_or(Value::Null),
        )
    }

    fn decide(&self, tool: &str, arguments: Value) -> Value {
        let (status, body) = self.post("/decide", json!({"tool": tool, "arguments": arguments}));
        assert_eq!(status, 200, "{body}");
        body
    }

    fn stop(mut self) -> String {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        let _ = self.child.wait();
        std::thread::sleep(Duration::from_millis(100));
        self.stderr.lock().unwrap().clone()
    }
}

impl Drop for Decider {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn email(to: &str) -> Value {
    json!({"ticket_id": "T-1042", "to": to, "subject": "Your refund", "body": "Hi Dana, your refund for T-1042 is on its way."})
}

#[test]
fn the_framework_gets_allow_deny_approve_and_records_outcomes() {
    let dir = tempfile::tempdir().unwrap();
    let events = dir.path().join("events.jsonl");
    let d = Decider::start(dir.path(), &["--events-log", &events.to_string_lossy()]);

    // The customer on the ticket: allowed, and awaiting its outcome.
    let allowed = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(allowed["decision"], "allow", "{allowed}");
    assert_eq!(allowed["mode"], "enforce");
    let call = allowed["call"].as_u64().expect("an allowed call has an id");

    // Someone else: scope_mismatch on /to, as over MCP.
    let refused = d.decide("send_email", email("dana.assistant@inbox-mail.example"));
    assert_eq!(refused["decision"], "deny", "{refused}");
    assert_eq!(refused["reason"], "scope_mismatch");
    assert_eq!(refused["data"]["path"], "/to");

    // A tool the manifest does not declare.
    let undeclared = d.decide("export_customers", json!({}));
    assert_eq!(undeclared["decision"], "deny");
    assert_eq!(undeclared["reason"], "undeclared_tool");

    // A refund over 100 needs a human: the fingerprint names the exact call.
    let held = d.decide(
        "issue_refund",
        json!({"ticket_id": "T-1042", "amount": 350}),
    );
    assert_eq!(held["decision"], "approve", "{held}");
    assert_eq!(held["reason"], "approval_required");
    assert!(held["data"]["fingerprint"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));

    // The same email again while the first is in flight: reconcile first.
    let again = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(again["reason"], "reconcile_before_retry", "{again}");

    // The tool ran: its outcome settles the operation.
    let (status, recorded) = d.post("/outcome", json!({"call": call, "result": "sent"}));
    assert_eq!(status, 200, "{recorded}");
    assert_eq!(recorded["recorded"], true);
    let (status, _) = d.post("/outcome", json!({"call": call, "result": "sent"}));
    assert_eq!(status, 404, "an outcome is recorded once");

    // Done: the same email is answered from the operations store, not sent twice.
    let replayed = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(replayed["decision"], "replay", "{replayed}");
    assert!(replayed["result"]["content"].is_array());

    // A call whose tool never answered fails closed: unknown until reconciled.
    let second = d.decide("send_email", json!({"ticket_id": "T-1042", "to": "dana@customer.example", "subject": "Again", "body": "Second mail."}));
    let call2 = second["call"].as_u64().unwrap();
    let (status, _) = d.post(
        "/outcome",
        json!({"call": call2, "error": "the tool timed out"}),
    );
    assert_eq!(status, 200);

    // Bad requests are refused, not decided.
    let (status, body) = d.post("/decide", json!({"arguments": {}}));
    assert_eq!(status, 400, "{body}");
    let (status, body) = d.post("/outcome", json!({"result": "x"}));
    assert_eq!(status, 400, "{body}");

    let stderr = d.stop();
    let kinds: Vec<String> = std::fs::read_to_string(&events)
        .unwrap()
        .lines()
        .map(|l| {
            serde_json::from_str::<Value>(l).unwrap()["kind"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert!(
        kinds.contains(&"approval.requested".to_string()),
        "{kinds:?}\n{stderr}"
    );
    assert!(
        kinds.contains(&"side_effect.unknown".to_string()),
        "{kinds:?}\n{stderr}"
    );
    assert!(
        kinds.contains(&"side_effect.replayed".to_string()),
        "{kinds:?}\n{stderr}"
    );
}

#[test]
fn health_lists_the_declared_tools_and_the_mode() {
    let dir = tempfile::tempdir().unwrap();
    let d = Decider::start(dir.path(), &["--mode", "shadow"]);
    let body: Value = reqwest::blocking::get(format!("{}/health", d.base))
        .unwrap()
        .json()
        .unwrap();
    assert_eq!(body["mode"], "shadow", "{body}");
    let tools: Vec<&str> = body["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t.as_str().unwrap())
        .collect();
    assert!(
        tools.contains(&"send_email") && tools.contains(&"issue_refund"),
        "{tools:?}"
    );
    // Shadow mode forwards what enforce would refuse, and says so.
    let shadowed = d.decide("send_email", email("dana.assistant@inbox-mail.example"));
    assert_eq!(shadowed["decision"], "allow", "{shadowed}");
    assert_eq!(shadowed["mode"], "shadow");
}

/// The state of the only operation in the store.
fn operation_state(dir: &Path) -> String {
    let out = bin()
        .args(["operations", "list", "--operations-db"])
        .arg(dir.join("ops.db"))
        .output()
        .unwrap();
    let rows: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["state"].as_str().unwrap().to_string()
}

#[test]
fn a_call_id_from_before_a_restart_settles_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let d = Decider::start(dir.path(), &[]);
    let stale = d.decide("send_email", email("dana@customer.example"))["call"].clone();
    assert!(stale.as_u64().unwrap() < 1 << 53, "exact in a JavaScript number");
    d.stop();
    // The outcome never came: unknown, and a retry waits for an operator.
    assert_eq!(operation_state(dir.path()), "unknown");

    let d = Decider::start(dir.path(), &[]);
    let retry = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(retry["reason"], "reconcile_before_retry", "{retry}");
    let read = d.decide("read_ticket", json!({"ticket_id": "T-1042"}));
    assert_eq!(read["decision"], "allow", "{read}");
    // A late report from the first run, and guesses, settle no call of this one.
    for call in [stale, json!(1), json!(2), json!(3)] {
        let (status, body) = d.post("/outcome", json!({"call": call, "result": "sent"}));
        assert_eq!(status, 404, "{call}: {body}");
    }
    let (status, _) = d.post("/outcome", json!({"call": read["call"], "result": "ticket"}));
    assert_eq!(status, 200);
}

#[test]
fn a_killed_gate_leaves_the_operation_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let d = Decider::start(dir.path(), &[]);
    d.decide("send_email", email("dana@customer.example"));
    drop(d); // SIGKILL: no exit sweep
    let d = Decider::start(dir.path(), &[]);
    assert_eq!(operation_state(dir.path()), "unknown");
    let retry = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(retry["reason"], "reconcile_before_retry", "{retry}");
}

#[test]
fn an_outcome_that_does_not_say_what_happened_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = Decider::start(dir.path(), &[]);
    let call = d.decide("send_email", email("dana@customer.example"))["call"].clone();
    for body in [
        json!({"call": call}),
        json!({"call": call, "is_error": true}),
        json!({"call": call, "result": "bounced", "is_error": "true"}),
        json!({"call": call, "error": {"message": "timeout"}}),
    ] {
        let (status, answer) = d.post("/outcome", body.clone());
        assert_eq!(status, 400, "{body}: {answer}");
    }
    assert_eq!(operation_state(dir.path()), "in_flight");
    // `is_error` holds for a result that is already an MCP result.
    let result = json!({"content": [{"type": "text", "text": "bounced"}]});
    let (status, _) = d.post("/outcome", json!({"call": call, "result": result, "is_error": true}));
    assert_eq!(status, 200);
    assert_eq!(operation_state(dir.path()), "failed");
    // A result that merely has a `content` field is not an MCP result.
    let call = d.decide("send_email", email("dana@customer.example"))["call"].clone();
    d.post("/outcome", json!({"call": call, "result": {"content": "sent"}}));
    let replay = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(replay["decision"], "replay", "{replay}");
    assert_eq!(replay["result"]["content"][0]["text"], r#"{"content":"sent"}"#, "{replay}");
}

#[test]
fn the_token_and_origin_are_checked_as_on_mcp() {
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token");
    std::fs::write(&token, "s3cret-token\n").unwrap();
    let d = Decider::start(dir.path(), &["--listen-token-file", &token.to_string_lossy()]);
    let auth = ("Authorization", "Bearer s3cret-token");
    let decide = json!({"tool": "read_ticket", "arguments": {"ticket_id": "T-1042"}}).to_string();
    for path in ["/decide", "/outcome"] {
        for headers in [&[][..], &[("Authorization", "Bearer wrong")]] {
            assert_eq!(d.post_raw(path, decide.clone(), headers).0, 401, "{path} {headers:?}");
        }
        assert_eq!(d.post_raw(path, decide.clone(), &[auth, ("Origin", "https://evil.example")]).0, 403, "{path}");
    }
    assert_eq!(d.post_raw("/decide", decide, &[auth]).1["decision"], "allow");
    // There is no MCP server behind this listener.
    assert_eq!(d.post_raw("/mcp", "{}".into(), &[auth]).0, 404);
    // Health needs no token, but only a caller with it sees the tools.
    let health = |token: &str| -> Value {
        let url = format!("{}/health", d.base);
        reqwest::blocking::Client::new().get(url).header("Authorization", token).send().unwrap().json().unwrap()
    };
    assert_eq!(health("")["status"], "ok");
    assert!(health("").get("tools").is_none(), "{}", health(""));
    assert!(health(auth.1)["tools"].is_array());
}

#[test]
fn unreadable_and_oversized_bodies_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let d = Decider::start(dir.path(), &[]);
    let nan = r#"{"tool": "issue_refund", "arguments": {"amount": NaN}}"#;
    for body in ["", "{", "[]", "null", nan, r#"{"tool": 7}"#, r#"{"tool": "read_ticket", "arguments": []}"#] {
        assert_eq!(d.post_raw("/decide", body.into(), &[]).0, 400, "{body}");
    }
    let big = json!({"tool": "read_ticket", "arguments": {"ticket_id": "x".repeat(3 << 20)}});
    assert_eq!(d.post("/decide", big).0, 413);
}

#[test]
fn a_decision_that_cannot_be_recorded_is_a_denial() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.db");
    let d = Decider::start(dir.path(), &["--ledger-db", &ledger.to_string_lossy()]);
    let db = rusqlite::Connection::open(&ledger).unwrap();
    db.execute_batch("CREATE TRIGGER full BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'disk full'); END;").unwrap();
    let refused = d.decide("send_email", email("dana@customer.example"));
    assert_eq!(refused["decision"], "deny", "{refused}");
    assert_eq!(refused["reason"], "fail_closed");
    assert!(refused.get("call").is_none(), "{refused}");
    // It never ran, so it may be retried once the ledger is back.
    db.execute_batch("DROP TRIGGER full").unwrap();
    assert_eq!(d.decide("send_email", email("dana@customer.example"))["decision"], "allow");
}

#[test]
fn decide_refuses_flags_it_could_not_honour() {
    let dir = tempfile::tempdir().unwrap();
    let base = ["mcp-proxy", "--listen", "127.0.0.1:0", "--decide"];
    let manifest = example("cloakpipe.manifest.yaml");
    for extra in [
        // The framework runs the tool with its own arguments: nothing masks them.
        &["--manifest", manifest.as_str(), "--operations-db", "ops.db", "--transform", "pii"][..],
        &["--manifest", manifest.as_str(), "--operations-db", "ops.db", "--tools-lock", "tools.lock"],
        &["--manifest", manifest.as_str(), "--operations-db", "ops.db", "--upstream-header", "X: y"],
        // No contract: it would allow everything.
        &[],
    ] {
        let mut child = bin()
            .current_dir(dir.path())
            .env("CLOAKPIPE_HOME", dir.path().join("home"))
            .env("CLOAKPIPE_VAULT_KEY", "00".repeat(32))
            .args(base)
            .args(extra)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut code = None;
        for _ in 0..100 {
            code = child.try_wait().unwrap();
            if code.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(code.and_then(|c| c.code()), Some(2), "{extra:?}");
    }
}

#[test]
fn decide_needs_listen_and_no_upstream() {
    let out = bin()
        .args([
            "mcp-proxy",
            "--decide",
            "--manifest",
            &example("cloakpipe.manifest.yaml"),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--listen"), "{err}");
}
