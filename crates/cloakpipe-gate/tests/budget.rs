//! A v1 manifest tool's `budget:`: a running total per key, kept on the
//! tool's operations, with an automatic limit (`auto`) and a ceiling (`max`).
//! And the stop file.

use cloakpipe_gate::operations::{Begin, OperationState, OperationStore, Origin};
use cloakpipe_gate::{Denial, GateMode, OperationKey, ToolGate};
use cloakpipe_receipt::approval::{sign_approval, Approval};
use cloakpipe_receipt::dsse::TrustedKey;
use cloakpipe_release::action::fingerprint;
use cloakpipe_release::v1::Manifest;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::Path;

const NOW: &str = "2026-12-23T14:30:00Z";

const MANIFEST: &str = r#"
release: support
version: "1"
tools:
  issue_refund:
    args:
      order_id: { type: string, pattern: "O-[0-9]{1,8}", required: true }
      intent: { type: string, pattern: "[A-Za-z0-9-]{1,40}", required: true }
      amount: { type: integer, required: true }
    side_effect: true
    idempotency_key: "{order_id}:{intent}"
    approval: { approvers: ["slack:#support-leads"], ttl: 15m, show: [amount] }
    budget: { sum: amount, per: "{order_id}", auto: 10000, max: 50000 }
"#;

fn manifest() -> Manifest {
    Manifest::parse_str(MANIFEST, Path::new(".")).unwrap()
}

fn gate(dir: &Path) -> ToolGate {
    ToolGate::from_manifest(GateMode::Enforce, &manifest())
        .with_task_context(Some(json!({"taskId": "T-4472"})))
        .unwrap()
        .with_operations(OperationStore::open(dir.join("ops.db")).unwrap())
        .unwrap()
        .with_approvals(dir, approvers())
}

fn approver() -> SigningKey {
    SigningKey::from_bytes(&[11u8; 32])
}

fn approvers() -> Vec<TrustedKey> {
    vec![TrustedKey { keyid: "lead-07".into(), public_key: approver().verifying_key().to_bytes() }]
}

fn refund(order: &str, intent: &str, amount: i64) -> Value {
    json!({"order_id": order, "intent": intent, "amount": amount})
}

/// File a receipt for `call`, naming `operation_id`.
fn approve(dir: &Path, call: &Value, operation_id: &str) {
    let fp = fingerprint(&manifest().digest(), "issue_refund", call);
    let a = Approval {
        release: manifest().digest().to_string(),
        tool: "issue_refund".into(),
        task_id: "T-4472".into(),
        operation_id: operation_id.into(),
        approver: "lead-07".into(),
        approved_at: "2026-12-23T14:29:00Z".into(),
        not_after: "2026-12-23T14:44:00Z".into(),
    };
    let env = sign_approval(&fp, &a, &approver(), "lead-07");
    std::fs::write(dir.join(format!("{}.approval.json", fp.hex())), serde_json::to_vec(&env).unwrap()).unwrap();
}

fn check(g: &ToolGate, call: &Value) -> Result<(), Denial> {
    g.check("issue_refund", Some(call), NOW)
}

/// Authorize `call` and forward it, as the interceptor does: its operation
/// is in flight, holding its amount.
fn forward(g: &ToolGate, call: &Value) -> OperationKey {
    let op = g.authorize("issue_refund", Some(call), NOW).unwrap().operation.unwrap();
    let draw = op.budget.as_ref().map(|b| (b.key.as_str(), b.amount, b.derived_id.as_str()));
    g.operations().unwrap().lock().unwrap().begin_for(&op.operation_id, "issue_refund", &op.fingerprint.0, &Origin::default(), draw, op.known).unwrap();
    op
}

fn settle(g: &ToolGate, op: &OperationKey, state: OperationState) {
    assert!(g.operations().unwrap().lock().unwrap().settle(&op.operation_id, state, Some("{}")).unwrap());
}

#[test]
fn the_limits_on_a_fresh_order() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    assert_eq!(check(&g, &refund("O-7921", "a", 10_000)), Ok(()));
    assert_eq!(check(&g, &refund("O-7921", "a", 10_001)), Err(Denial::ApprovalRequired));
    assert_eq!(check(&g, &refund("O-7921", "a", 50_000)), Err(Denial::ApprovalRequired));
    assert_eq!(check(&g, &refund("O-7921", "a", 50_001)), Err(Denial::BudgetExceeded));
    assert_eq!(Denial::BudgetExceeded.code(), "budget_exceeded");
}

#[test]
fn amounts_are_whole_and_positive() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let bad = Err(Denial::ArgumentInvalid { path: Some("/amount".into()) });
    assert_eq!(check(&g, &refund("O-7921", "a", 0)), bad);
    assert_eq!(check(&g, &refund("O-7921", "a", -500)), bad);
    assert_eq!(check(&g, &json!({"order_id": "O-7921", "intent": "a", "amount": 70.5})), bad);
    assert_eq!(check(&g, &json!({"order_id": "O-7921", "intent": "a", "amount": u64::MAX})), bad);
}

#[test]
fn two_refunds_that_cross_the_automatic_limit_together() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    // The first is still in flight when the second arrives.
    forward(&g, &refund("O-7921", "first", 7_000));
    assert_eq!(check(&g, &refund("O-7921", "second", 7_000)), Err(Denial::ApprovalRequired));
    // Another order has its own total.
    assert_eq!(check(&g, &refund("O-7922", "second", 7_000)), Ok(()));
}

#[test]
fn what_an_operation_holds_follows_its_state() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let next = refund("O-7921", "next", 4_000);

    let op = forward(&g, &refund("O-7921", "first", 7_000));
    assert_eq!(check(&g, &next), Err(Denial::ApprovalRequired), "in flight: held");
    settle(&g, &op, OperationState::Unknown);
    assert_eq!(check(&g, &next), Err(Denial::ApprovalRequired), "unknown: still held");

    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let op = forward(&g, &refund("O-7921", "first", 7_000));
    settle(&g, &op, OperationState::Failed);
    assert_eq!(check(&g, &next), Ok(()), "failed: released");

    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let op = forward(&g, &refund("O-7921", "first", 7_000));
    settle(&g, &op, OperationState::Done);
    assert_eq!(check(&g, &next), Err(Denial::ApprovalRequired), "done: spent");
    assert_eq!(check(&g, &refund("O-7921", "next", 3_000)), Ok(()), "exactly the limit runs");
}

#[test]
fn a_retry_is_not_counted_twice() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let call = refund("O-7921", "first", 7_000);
    let op = forward(&g, &call);
    settle(&g, &op, OperationState::Done);
    // The same intent again is the same operation: it passes the gate (and
    // the interceptor then answers it from the store).
    assert_eq!(g.authorize("issue_refund", Some(&call), NOW).unwrap().operation.unwrap().operation_id, op.operation_id);
}

#[test]
fn an_approval_lets_a_call_past_auto_and_never_past_max() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let big = refund("O-7921", "big", 24_000);
    assert_eq!(check(&g, &big), Err(Denial::ApprovalRequired));
    approve(dir.path(), &big, "R-7921-01");
    let op = forward(&g, &big);
    assert_eq!(op.operation_id, "R-7921-01");
    settle(&g, &op, OperationState::Done);
    // Its retry is the receipt's operation, not a second 24000.
    assert_eq!(g.authorize("issue_refund", Some(&big), NOW).unwrap().operation.unwrap().operation_id, "R-7921-01");

    // 24000 spent: 26000 more reaches the ceiling, 26001 passes it, receipt or not.
    let rest = refund("O-7921", "rest", 26_001);
    assert_eq!(check(&g, &rest), Err(Denial::BudgetExceeded));
    approve(dir.path(), &rest, "R-7921-02");
    assert_eq!(check(&g, &rest), Err(Denial::BudgetExceeded));
    let fits = refund("O-7921", "rest", 26_000);
    assert_eq!(check(&g, &fits), Err(Denial::ApprovalRequired));
    approve(dir.path(), &fits, "R-7921-03");
    assert_eq!(check(&g, &fits), Ok(()));
}

#[test]
fn a_retry_keeps_its_operation_when_the_total_has_moved() {
    // Ran unapproved; later spend means the same call would now need approval.
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let y = refund("O-7921", "y", 6_000);
    let ran = forward(&g, &y);
    settle(&g, &ran, OperationState::Done);
    let z = refund("O-7921", "z", 5_000);
    approve(dir.path(), &z, "R-z");
    let op = forward(&g, &z);
    settle(&g, &op, OperationState::Done);
    let again = |g: &ToolGate| g.authorize("issue_refund", Some(&y), NOW).unwrap().operation.unwrap().operation_id;
    assert_eq!(again(&g), ran.operation_id, "a retry, not a call that needs approval");
    // A receipt naming another operation does not make it a second refund.
    approve(dir.path(), &y, "R-y");
    assert_eq!(again(&g), ran.operation_id);

    // Unknown outcome: the retry is still that operation, to be reconciled.
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let ran = forward(&g, &y);
    settle(&g, &ran, OperationState::Unknown);
    let op = forward(&g, &z_approved(dir.path()));
    settle(&g, &op, OperationState::Done);
    approve(dir.path(), &y, "R-y");
    assert_eq!(again(&g), ran.operation_id);

    // Ran approved; an earlier call then failed, so it would no longer need approval.
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let x = forward(&g, &refund("O-7921", "x", 6_000));
    let y = refund("O-7921", "y", 5_000);
    approve(dir.path(), &y, "R-y");
    let ran = forward(&g, &y);
    assert_eq!(ran.operation_id, "R-y");
    settle(&g, &ran, OperationState::Done);
    settle(&g, &x, OperationState::Failed);
    assert_eq!(g.authorize("issue_refund", Some(&y), NOW).unwrap().operation.unwrap().operation_id, "R-y");

    // Near the ceiling, a completed call's retry is still a retry.
    let fill = refund("O-7921", "fill", 39_000);
    approve(dir.path(), &fill, "R-fill");
    let op = forward(&g, &fill);
    settle(&g, &op, OperationState::Done);
    assert_eq!(g.authorize("issue_refund", Some(&y), NOW).unwrap().operation.unwrap().operation_id, "R-y");
    // The same intent with another amount is a different call under that id.
    assert!(matches!(check(&g, &refund("O-7921", "y", 5_001)), Err(Denial::OperationConflict { .. })));
}

/// An approved 5000 on the same order.
fn z_approved(dir: &Path) -> Value {
    let z = refund("O-7921", "z", 5_000);
    approve(dir, &z, "R-z");
    z
}

#[test]
fn an_approval_granted_before_the_order_filled_up_does_not_run_after() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let held = refund("O-7921", "held", 30_000);
    approve(dir.path(), &held, "R-1");
    // Meanwhile another approved refund ran on the same order.
    let other = refund("O-7921", "other", 30_000);
    approve(dir.path(), &other, "R-2");
    let op = forward(&g, &other);
    settle(&g, &op, OperationState::Done);
    assert_eq!(check(&g, &held), Err(Denial::BudgetExceeded));
}

#[test]
fn a_budget_request_names_the_approval_routes() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    assert_eq!(g.approval_request("issue_refund", Some(&refund("O-7921", "a", 9_000))), None);
    let req = g.approval_request("issue_refund", Some(&refund("O-7921", "a", 24_000))).unwrap();
    assert_eq!(req.approvers, ["slack:#support-leads"]);
}

#[test]
fn the_stop_file_refuses_every_call_while_it_exists() {
    let dir = tempfile::tempdir().unwrap();
    let stop = dir.path().join("stop");
    let g = gate(dir.path()).with_stop_file(&stop);
    let call = refund("O-7921", "a", 100);
    assert_eq!(check(&g, &call), Ok(()));
    cloakpipe_gate::stop::stop(&stop, "refunds look wrong").unwrap();
    assert_eq!(check(&g, &call), Err(Denial::Stopped));
    assert_eq!(g.check("no_such_tool", None, NOW), Err(Denial::Stopped));
    assert_eq!(Denial::Stopped.code(), "emergency_stop");
    assert!(Denial::Stopped.holds_in_shadow());
    assert_eq!(cloakpipe_gate::stop::status(&stop).unwrap()["reason"], "refunds look wrong");
    assert!(cloakpipe_gate::stop::resume(&stop, "checked with finance").unwrap());
    assert_eq!(check(&g, &call), Ok(()));
    assert!(!cloakpipe_gate::stop::resume(&stop, "again").unwrap(), "not stopped: nothing to resume");
}

#[test]
fn a_budget_is_checked_at_load() {
    let with = |budget: &str| {
        let src = MANIFEST.replace(r#"budget: { sum: amount, per: "{order_id}", auto: 10000, max: 50000 }"#, budget);
        Manifest::parse_str(&src, Path::new(".")).map(|_| ()).map_err(|e| e.to_string())
    };
    assert!(with(r#"budget: { sum: amount, per: "{order_id}", max: 50000 }"#).is_ok());
    for (budget, why) in [
        (r#"budget: { sum: intent, per: "{order_id}", max: 5 }"#, "type: integer"),
        (r#"budget: { sum: total, per: "{order_id}", max: 5 }"#, "type: integer"),
        (r#"budget: { sum: amount, per: "{customer}", max: 5 }"#, "type: string or integer"),
        (r#"budget: { sum: amount, per: "fixed", max: 5 }"#, "budget.per"),
        (r#"budget: { sum: amount, per: "{order_id}", max: 0 }"#, "budget.max"),
        (r#"budget: { sum: amount, per: "{order_id}", auto: 6, max: 5 }"#, "budget.auto"),
        (r#"budget: { sum: amount, per: "{order_id}", max: 5, window: 1d }"#, "unknown field"),
    ] {
        let err = with(budget).unwrap_err();
        assert!(err.contains(why), "{budget}: {err}");
    }
    let read_only = MANIFEST.replace("    side_effect: true\n    idempotency_key: \"{order_id}:{intent}\"\n", "");
    let err = Manifest::parse_str(&read_only, Path::new(".")).unwrap_err().to_string();
    assert!(err.contains("side-effecting"), "{err}");
}

#[test]
fn a_budget_hold_needs_the_tools_quorum() {
    let text = MANIFEST.replace(r##"approvers: ["slack:#support-leads"]"##, r##"approvers: { from: ["slack:#support-leads"], count: 2 }"##);
    assert_ne!(text, MANIFEST);
    let m = Manifest::parse_str(&text, Path::new(".")).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let g = ToolGate::from_manifest(GateMode::Enforce, &m)
        .with_task_context(Some(json!({"taskId": "T-4472"})))
        .unwrap()
        .with_operations(OperationStore::open(dir.path().join("ops.db")).unwrap())
        .unwrap()
        .with_approvals(dir.path(), approvers());
    let held = refund("O-7921", "a", 12_000);
    assert_eq!(g.approval_request("issue_refund", Some(&held)).unwrap().required, Some(2));
    assert_eq!(check(&g, &held), Err(Denial::ApprovalRequired));
}

#[test]
fn a_retry_taken_for_an_operation_that_then_failed_is_not_forwarded_unchecked() {
    let dir = tempfile::tempdir().unwrap();
    let g = gate(dir.path());
    let y = refund("O-7921", "y", 6_000);
    let ran = forward(&g, &y);
    // The retry is decided while the first try is in flight ...
    let retry = g.authorize("issue_refund", Some(&y), NOW).unwrap().operation.unwrap();
    assert!(retry.known && retry.budget.is_none());
    // ... which fails before the retry reaches the store.
    settle(&g, &ran, OperationState::Failed);
    let store = g.operations().unwrap();
    let begun = store.lock().unwrap().begin_for(&retry.operation_id, "issue_refund", &retry.fingerprint.0, &Origin::default(), None, retry.known).unwrap();
    assert_eq!(begun, Begin::Released);
    assert_eq!(store.lock().unwrap().get(&ran.operation_id).unwrap().unwrap().state, OperationState::Failed);
    // The next try is decided in full, and holds its amount.
    let next = forward(&g, &y);
    assert!(!next.known && next.budget.is_some());
}
