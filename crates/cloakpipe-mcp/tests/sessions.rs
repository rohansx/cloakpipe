//! Several tasks in one gate (docs/SESSIONS.md): each call is decided
//! against its own session, and nothing one task is granted, refused or
//! leaves behind is taken for another's.

#[path = "support/broker.rs"]
mod broker;

use broker::{rfc3339, StubBroker};
use cloakpipe_ledger::decision::{Event, Outcome};
use cloakpipe_ledger::{GateKey, LedgerStore};
use cloakpipe_mcp::broker::{task_dir, ApprovalBroker, BrokerConfig, RequestStatus};
use cloakpipe_mcp::operations::OperationStore;
use cloakpipe_mcp::session::{NewSession, Session, SessionStore};
use cloakpipe_mcp::{Action, DecisionLog, Denial, GateMode, Interceptor, ProxyContext, ToolGate};
use cloakpipe_receipt::approval::{sign_approval, Approval};
use cloakpipe_receipt::dsse::TrustedKey;
use cloakpipe_release::action::ToolCallFingerprint;
use cloakpipe_release::v1::Manifest;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;

const SECRET: &[u8] = b"gate-secret-0123456789";
const WAIT: Duration = Duration::from_secs(10);
const KEYID: &str = "ed25519:approver-test-1";

const MANIFEST: &str = r#"
release: refunds
version: "3"
tools:
  issue_refund:
    args:
      amount: { type: integer, min: 0, max: 5000, required: true }
    approval: { when: "amount > 100", ttl: 15m, show: [amount] }
  send_email:
    args:
      to: { type: string, one_of_context: ["ticket.email"], required: true }
    side_effect: true
"#;

fn approver() -> SigningKey {
    SigningKey::from_bytes(&[7u8; 32])
}

fn trusted() -> Vec<TrustedKey> {
    vec![TrustedKey { keyid: KEYID.into(), public_key: approver().verifying_key().to_bytes() }]
}

fn task(id: &str) -> Value {
    json!({"taskId": id, "ticket": {"email": format!("{id}@customer.example")}})
}

fn session(id: &str) -> Session {
    Session::new(format!("ses-{id}"), task(id)).unwrap()
}

fn gate(implicit: &str) -> ToolGate {
    let m = Manifest::parse_str(MANIFEST, Path::new(".")).unwrap();
    ToolGate::from_manifest(GateMode::Enforce, &m).with_task_context(Some(task(implicit))).unwrap()
}

fn now() -> String {
    rfc3339(chrono::Utc::now())
}

fn refund() -> Value {
    json!({"amount": 350})
}

/// A finished request for `task_id`'s call `fingerprint`, as a broker reports it.
fn record(g: &ToolGate, fingerprint: &str, task_id: &str, status: &str) -> Value {
    let mut raw = [0u8; 32];
    hex::decode_to_slice(fingerprint.trim_start_matches("sha256:"), &mut raw).unwrap();
    let at = chrono::Utc::now();
    let mut record = json!({"fingerprint": fingerprint, "task_id": task_id, "status": status});
    if status == "approved" {
        let a = Approval {
            release: g.release().to_string(),
            tool: "issue_refund".into(),
            task_id: task_id.into(),
            operation_id: uuid::Uuid::new_v4().to_string(),
            approver: KEYID.into(),
            approved_at: rfc3339(at),
            not_after: rfc3339(at + chrono::Duration::seconds(600)),
        };
        record["envelope"] = serde_json::to_value(sign_approval(&ToolCallFingerprint(raw), &a, &approver(), KEYID)).unwrap();
    }
    record
}

fn brokered(dir: &Path, stub: &StubBroker) -> (ToolGate, std::sync::Arc<ApprovalBroker>) {
    let g = gate("t-0").with_approvals(dir, trusted());
    let b = ApprovalBroker::manual(BrokerConfig::new(&stub.url(), SECRET.to_vec()), &g, vec![]).unwrap();
    (g.with_broker(b.clone()), b)
}

// ── approvals ───────────────────────────────────────────────────────────

#[test]
fn the_same_call_in_two_tasks_is_approved_for_one_and_denied_for_the_other() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubBroker::start(SECRET);
    let (g, b) = brokered(dir.path(), &stub);
    let (one, two) = (session("t-1"), session("t-2"));
    let args = refund();
    let check = |s: &Session| g.authorize_in(s, "issue_refund", Some(&args), &now()).map(|_| ());

    // Two tasks, two requests: neither is taken for a retry of the other.
    for s in [&one, &two] {
        assert_eq!(check(s), Err(Denial::ApprovalRequired));
        assert_eq!(g.request_approval_in(s, "issue_refund", Some(&args), None), Some(RequestStatus::Requested));
    }
    let posts = stub.wait_for_posts(2, WAIT);
    let mut tasks: Vec<Value> = posts.iter().map(|p| p.json()["task_id"].clone()).collect();
    tasks.sort_by_key(Value::to_string);
    assert_eq!(tasks, [json!("t-1"), json!("t-2")]);

    let fp = g.approval_request_in(&one, "issue_refund", Some(&args)).unwrap().fingerprint;
    stub.finish(record(&g, &fp, "t-1", "approved"));
    stub.finish(record(&g, &fp, "t-2", "denied"));
    b.poll_once().unwrap();
    assert_eq!(check(&one), Ok(()));
    assert_eq!(check(&two), Err(Denial::ApprovalDenied));
    // The implicit session has neither.
    assert_eq!(g.check("issue_refund", Some(&args), &now()), Err(Denial::ApprovalRequired));

    // The other way round, over what is already on disk: still each its own.
    stub.finish(record(&g, &fp, "t-0", "denied"));
    b.poll_once().unwrap();
    assert_eq!(check(&one), Ok(()), "the implicit session's denial is not this task's");
    assert_eq!(g.check("issue_refund", Some(&args), &now()), Err(Denial::ApprovalDenied));
}

#[test]
fn receipts_of_a_session_live_in_its_tasks_directory_and_the_implicit_ones_stay_flat() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate("t-0").with_approvals(dir.path(), trusted());
    let one = session("t-1");
    let args = refund();
    let fp = g.approval_request("issue_refund", Some(&args)).unwrap().fingerprint;
    let name = format!("{}.approval.json", fp.trim_start_matches("sha256:"));
    let write = |dir: &Path, task_id: &str| {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(&name), record(&g, &fp, task_id, "approved")["envelope"].to_string()).unwrap();
    };

    // An approvals directory from before sessions keeps working.
    write(dir.path(), "t-0");
    assert_eq!(g.check("issue_refund", Some(&args), &now()), Ok(()));
    // Flat files are the implicit session's alone, whoever they are signed for.
    write(dir.path(), "t-1");
    assert_eq!(g.authorize_in(&one, "issue_refund", Some(&args), &now()), Err(Denial::ApprovalRequired));

    let own = task_dir(dir.path(), None, "t-1");
    // The directory is a hash: a task id never becomes a path.
    assert_eq!(own.parent(), Some(dir.path()));
    assert_eq!(task_dir(dir.path(), None, "../../etc").parent(), Some(dir.path()));
    write(&own, "t-2");
    assert_eq!(g.authorize_in(&one, "issue_refund", Some(&args), &now()), Err(Denial::ApprovalInvalid));
    write(&own, "t-1");
    assert!(g.authorize_in(&one, "issue_refund", Some(&args), &now()).is_ok());
}

#[test]
fn a_record_that_names_no_task_is_the_implicit_sessions() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubBroker::start(SECRET);
    let (g, b) = brokered(dir.path(), &stub);
    let one = session("t-1");
    let args = refund();
    g.request_approval_in(&one, "issue_refund", Some(&args), None);
    let fp = g.approval_request("issue_refund", Some(&args)).unwrap().fingerprint;
    stub.finish(json!({"fingerprint": fp, "status": "denied"}));
    b.poll_once().unwrap();
    assert_eq!(g.check("issue_refund", Some(&args), &now()), Err(Denial::ApprovalDenied));
    assert_eq!(g.authorize_in(&one, "issue_refund", Some(&args), &now()).map(|_| ()), Err(Denial::ApprovalRequired));
}

#[test]
fn a_gate_with_sessions_only_takes_records_that_name_a_task() {
    let dir = tempfile::tempdir().unwrap();
    let stub = StubBroker::start(SECRET);
    let mut store = SessionStore::open(dir.path().join("state.db")).unwrap();
    let new = NewSession { release: "refunds".into(), principal: None, parent: None, task: task("t-1"), max_steps: None, ttl_secs: 600 };
    let (row, _) = store.create(new, chrono::Utc::now().timestamp(), |_| Ok(())).unwrap();
    let m = Manifest::parse_str(MANIFEST, Path::new(".")).unwrap();
    let g = ToolGate::from_manifest(GateMode::Enforce, &m).with_sessions(store, None).unwrap().with_approvals(dir.path(), trusted());
    let b = ApprovalBroker::manual(BrokerConfig::new(&stub.url(), SECRET.to_vec()), &g, vec![]).unwrap();
    let g = g.with_broker(b.clone());
    let s = g.session(Some(&row.id), chrono::Utc::now().timestamp()).unwrap();
    let args = refund();
    g.request_approval_in(&s, "issue_refund", Some(&args), None);
    let fp = g.approval_request_in(&s, "issue_refund", Some(&args)).unwrap().fingerprint;

    stub.finish(json!({"fingerprint": fp, "status": "denied"}));
    b.poll_once().unwrap();
    assert_eq!(g.authorize_in(&s, "issue_refund", Some(&args), &now()).err(), Some(Denial::ApprovalRequired));
    stub.finish(record(&g, &fp, "t-1", "approved"));
    b.poll_once().unwrap();
    assert!(g.authorize_in(&s, "issue_refund", Some(&args), &now()).is_ok());
}

#[test]
fn a_session_needs_a_task_id_and_never_prints_its_context() {
    for bad in [json!({}), json!({"taskId": ""}), json!({"taskId": 7}), json!([]), json!("t-1")] {
        assert!(Session::new("s".into(), bad.clone()).is_err(), "{bad}");
    }
    assert!(!format!("{:?}", session("t-1")).contains("customer.example"));
}

// ── what a lost process leaves ──────────────────────────────────────────

fn interceptor(dir: &Path, implicit: &str) -> Interceptor {
    let g = gate(implicit).with_operations(OperationStore::open(dir.join("ops.db")).unwrap()).unwrap();
    let decisions = DecisionLog::open(dir.join("ledger.db").to_str().unwrap(), GateKey::from_seed([9; 32])).unwrap();
    Interceptor::new(ProxyContext { pii: None, ledger_db: None, release: None, gate: Some(g), decisions: Some(decisions), events: vec![], capture: None })
        .unwrap()
}

#[test]
fn a_recovered_operation_is_recorded_under_the_task_that_started_it() {
    let dir = tempfile::tempdir().unwrap();
    {
        let i = interceptor(dir.path(), "t-1");
        let call = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "send_email", "arguments": {"to": "t-1@customer.example"}}});
        assert!(matches!(i.on_agent_line(&call.to_string())[..], [Action::ToUpstream { .. }]));
        // Lost here: no reply, no exit sweep.
    }
    drop(interceptor(dir.path(), "t-2"));
    let entries = LedgerStore::open(dir.path().join("ledger.db").to_str().unwrap()).unwrap().decisions().unwrap();
    let lost: Vec<_> = entries.iter().filter(|e| e.event == Event::Outcome).collect();
    assert_eq!(lost.len(), 1, "{entries:?}");
    assert_eq!(lost[0].outcome, Some(Outcome::Unknown));
    assert_eq!(lost[0].task_id.as_deref(), Some("t-1"), "not the task of the process that found it");
}

#[test]
fn an_operation_started_before_tasks_were_stored_names_none() {
    let dir = tempfile::tempdir().unwrap();
    OperationStore::open(dir.path().join("ops.db")).unwrap().begin("op-old", "send_email", &[9; 32]).unwrap();
    drop(interceptor(dir.path(), "t-2"));
    let entries = LedgerStore::open(dir.path().join("ledger.db").to_str().unwrap()).unwrap().decisions().unwrap();
    assert_eq!((entries.len(), entries[0].task_id.as_deref()), (1, None), "{entries:?}");
}

// ── budgets of an implicit session ──────────────────────────────────────

/// A gate whose manifest limits its one session.
fn limited(dir: &Path, mode: GateMode, limits: &str) -> Interceptor {
    let m = Manifest::parse_str(&format!("{MANIFEST}{limits}"), Path::new(".")).unwrap();
    let g = ToolGate::from_manifest(mode, &m)
        .with_task_context(Some(task("t-1")))
        .unwrap()
        .with_approvals(dir.join("approvals"), trusted())
        .with_operations(OperationStore::open(dir.join("ops.db")).unwrap())
        .unwrap();
    let decisions = DecisionLog::open(dir.join("ledger.db").to_str().unwrap(), GateKey::from_seed([9; 32])).unwrap();
    Interceptor::new(ProxyContext { pii: None, ledger_db: None, release: None, gate: Some(g), decisions: Some(decisions), events: vec![], capture: None })
        .unwrap()
}

/// Make a call: "forwarded", "replayed", or the reason it was refused.
fn call(i: &Interceptor, id: u64, tool: &str, args: Value) -> String {
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}});
    match &i.on_agent_line(&msg.to_string())[..] {
        [Action::ToUpstream { .. }] => "forwarded".into(),
        [Action::ToAgent(reply)] => {
            let reply: Value = serde_json::from_str(reply).unwrap();
            reply["error"]["data"]["reason"].as_str().unwrap_or("replayed").into()
        }
        other => panic!("{} actions", other.len()),
    }
}

#[test]
fn only_forwarded_calls_count() {
    let dir = tempfile::tempdir().unwrap();
    let i = limited(dir.path(), GateMode::Enforce, "loop: { max_steps: 3, max_repeats: 2 }\n");
    // Refused, or waiting for approval: neither a step nor a repeat.
    for id in 0..5 {
        assert_eq!(call(&i, id, "issue_refund", refund()), "approval_required");
        assert_eq!(call(&i, id, "issue_refund", json!({"amount": -1})), "argument_invalid");
    }
    let mail = json!({"to": "t-1@customer.example"});
    assert_eq!(call(&i, 10, "send_email", mail.clone()), "forwarded");
    i.on_upstream_line("default", &json!({"jsonrpc": "2.0", "id": 10, "result": {"content": []}}).to_string());
    // Answered from the operations store: not sent, so not counted.
    for id in 11..16 {
        assert_eq!(call(&i, id, "send_email", mail.clone()), "replayed");
    }
    // An entry that cannot be written: the call is not sent, nor counted.
    let db = rusqlite::Connection::open(dir.path().join("ledger.db")).unwrap();
    db.execute_batch("CREATE TRIGGER full BEFORE INSERT ON decisions BEGIN SELECT RAISE(ABORT, 'disk full'); END;").unwrap();
    for id in 20..25 {
        assert_eq!(call(&i, id, "issue_refund", json!({"amount": 1})), "fail_closed");
    }
    db.execute_batch("DROP TRIGGER full;").unwrap();
    assert_eq!(call(&i, 30, "issue_refund", json!({"amount": 1})), "forwarded");
    assert_eq!(call(&i, 31, "issue_refund", json!({"amount": 1})), "forwarded");
    // No budget left: nobody is asked to approve it.
    assert_eq!(call(&i, 32, "issue_refund", refund()), "budget_exceeded");
    assert_eq!(call(&i, 33, "issue_refund", json!({"amount": 2})), "budget_exceeded");
    assert_eq!(call(&i, 34, "send_email", mail), "budget_exceeded", "stopped");
    // The entries name no session: there is only the one.
    let entries = LedgerStore::open(dir.path().join("ledger.db").to_str().unwrap()).unwrap().decisions().unwrap();
    assert!(entries.iter().all(|e| e.session.is_none() && e.task_id.as_deref() == Some("t-1")));
}

#[test]
fn a_loop_of_an_implicit_session_is_broken() {
    let dir = tempfile::tempdir().unwrap();
    let i = limited(dir.path(), GateMode::Enforce, "loop: { max_repeats: 2 }\n");
    let made: Vec<String> = (0..4).map(|id| call(&i, id, "issue_refund", json!({"amount": 1}))).collect();
    assert_eq!(made, ["forwarded", "forwarded", "loop_detected", "loop_detected"]);
}

#[test]
fn a_side_effect_over_budget_is_released_not_left_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let i = limited(dir.path(), GateMode::Enforce, "loop: { max_steps: 1 }\n");
    assert_eq!(call(&i, 1, "issue_refund", json!({"amount": 1})), "forwarded");
    assert_eq!(call(&i, 2, "send_email", json!({"to": "t-1@customer.example"})), "budget_exceeded");
    drop(i);
    // A gate started anew has a new session, and may do it.
    let i = limited(dir.path(), GateMode::Enforce, "loop: { max_steps: 1 }\n");
    assert_eq!(call(&i, 1, "send_email", json!({"to": "t-1@customer.example"})), "forwarded");
}

#[test]
fn shadow_mode_records_a_limit_and_forwards() {
    let dir = tempfile::tempdir().unwrap();
    let i = limited(dir.path(), GateMode::Shadow, "loop: { max_steps: 1 }\n");
    for id in 0..3 {
        assert_eq!(call(&i, id, "issue_refund", json!({"amount": id})), "forwarded");
    }
    let entries = LedgerStore::open(dir.path().join("ledger.db").to_str().unwrap()).unwrap().decisions().unwrap();
    let found: Vec<(&str, bool)> = entries.iter().map(|e| (e.reason.as_str(), e.forwarded)).collect();
    assert_eq!(found, [("ok", true), ("budget_exceeded", true), ("budget_exceeded", true)]);
}

// ── side effects across tasks ───────────────────────────────────────────

const KEYED: &str = r#"
release: orders
version: "1"
tools:
  charge:
    args: { order: { type: string, required: true } }
    side_effect: true
    idempotency_key: "{order}"
  fire: { side_effect: true }
  ping: {}
"#;

/// An interceptor on `dir`'s stores; explicit sessions unless `implicit`.
fn keyed(dir: &Path, limits: &str, implicit: Option<&str>) -> Interceptor {
    let m = Manifest::parse_str(&format!("{KEYED}{limits}"), Path::new(".")).unwrap();
    let g = ToolGate::from_manifest(GateMode::Enforce, &m).with_operations(OperationStore::open(dir.join("ops.db")).unwrap()).unwrap();
    let g = match implicit {
        Some(id) => g.with_task_context(Some(task(id))).unwrap(),
        None => g.with_sessions(SessionStore::open(dir.join("state.db")).unwrap(), None).unwrap(),
    };
    Interceptor::new(ProxyContext { pii: None, ledger_db: None, release: None, gate: Some(g), decisions: None, events: vec![], capture: None }).unwrap()
}

fn opened(dir: &Path, id: &str) -> String {
    let new = NewSession { release: "orders".into(), principal: None, parent: None, task: task(id), max_steps: None, ttl_secs: 600 };
    SessionStore::open(dir.join("state.db")).unwrap().create(new, chrono::Utc::now().timestamp(), |_| Ok(())).unwrap().0.id
}

/// A call of `session`'s, answered at once if forwarded: what came of it,
/// and all the agent was sent.
fn call_in(i: &Interceptor, session: Option<&str>, id: u64, tool: &str, args: Option<Value>) -> (String, String) {
    let mut params = json!({"name": tool});
    if let Some(args) = args {
        params["arguments"] = args;
    }
    let msg = json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params});
    match &i.on_agent_line_in(session, &msg.to_string())[..] {
        [Action::ToUpstream { .. }] => {
            let result = json!({"content": [{"type": "text", "text": format!("result of call {id}")}]});
            i.on_upstream_line("default", &json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string());
            ("forwarded".into(), String::new())
        }
        [Action::ToAgent(reply)] => {
            let v: Value = serde_json::from_str(reply).unwrap();
            (v["error"]["data"]["reason"].as_str().unwrap_or("replayed").into(), reply.clone())
        }
        other => panic!("{} actions", other.len()),
    }
}

#[test]
fn a_task_is_never_given_another_tasks_result() {
    let dir = tempfile::tempdir().unwrap();
    let i = keyed(dir.path(), "", None);
    let (a, again, b) = (opened(dir.path(), "t-a"), opened(dir.path(), "t-a"), opened(dir.path(), "t-b"));
    let order = || Some(json!({"order": "1"}));
    assert_eq!(call_in(&i, Some(&a), 1, "charge", order()).0, "forwarded");
    let (outcome, reply) = call_in(&i, Some(&b), 2, "charge", order());
    assert_eq!(outcome, "operation_conflict");
    assert!(!reply.contains("result of call"), "{reply}");
    // It is still done once, and still the first task's to ask about.
    assert_eq!(call_in(&i, Some(&a), 3, "charge", order()).0, "replayed");
    assert_eq!(call_in(&i, Some(&again), 4, "charge", order()).0, "replayed", "the same task in another session");
}

#[test]
fn an_operation_of_no_known_task_is_replayed_to_an_implicit_session_only() {
    let dir = tempfile::tempdir().unwrap();
    let order = || Some(json!({"order": "1"}));
    assert_eq!(call_in(&keyed(dir.path(), "", Some("t-a")), None, 1, "charge", order()).0, "forwarded");
    // As an earlier version left it.
    let db = rusqlite::Connection::open(dir.path().join("ops.db")).unwrap();
    db.execute_batch("DELETE FROM operation_origin").unwrap();
    drop(db);
    let session = opened(dir.path(), "t-a");
    assert_eq!(call_in(&keyed(dir.path(), "", None), Some(&session), 2, "charge", order()).0, "operation_conflict");
    assert_eq!(call_in(&keyed(dir.path(), "", Some("t-a")), None, 3, "charge", order()).0, "replayed");
}

#[test]
fn no_arguments_are_the_same_call_however_they_are_written() {
    let dir = tempfile::tempdir().unwrap();
    let i = keyed(dir.path(), "loop: { max_repeats: 2 }\n", None);
    // (An explicit null is argument_invalid.)
    let forms = [None, Some(json!({})), None];
    let s = opened(dir.path(), "t-1");
    let pings: Vec<String> = forms.iter().zip(1..).map(|(args, n)| call_in(&i, Some(&s), n, "ping", args.clone()).0).collect();
    assert_eq!(pings, ["forwarded", "forwarded", "loop_detected"]);
    let s = opened(dir.path(), "t-2");
    let fired: Vec<String> = forms.iter().zip(11..).map(|(args, n)| call_in(&i, Some(&s), n, "fire", args.clone()).0).collect();
    assert_eq!(fired, ["forwarded", "replayed", "replayed"], "one side effect");
}
