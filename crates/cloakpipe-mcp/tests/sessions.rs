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
use cloakpipe_mcp::session::Session;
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
