//! The optional `session` member and the `session.*` events: an entry
//! without them is exactly what earlier versions wrote.

use cloakpipe_ledger::decision::{DecisionDraft, Event, SessionInfo};
use cloakpipe_ledger::{GateKey, LedgerStore};

#[test]
fn an_entry_without_a_session_has_the_members_it_always_had() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = LedgerStore::open(dir.path().join("l.db").to_str().unwrap()).unwrap();
    let key = GateKey::from_seed([3; 32]);
    let plain = s.append_decision(DecisionDraft { task_id: Some("t-1".into()), ..DecisionDraft::call() }, &key).unwrap();
    let v = serde_json::to_value(&plain).unwrap();
    let mut members: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    members.sort();
    assert_eq!(
        members,
        [
            "approval", "args_fingerprint", "decision", "entry_hash", "event", "forwarded", "kind", "mode", "operation_id", "outcome", "path",
            "policy_digest", "policy_version", "prev_hash", "reason", "release", "seq", "sig", "signer", "task_id", "tool", "ts"
        ]
    );
    let session = SessionInfo { id: "ses_1".into(), max_steps: Some(4), ..SessionInfo::default() };
    let opened = s.append_decision(DecisionDraft { session: Some(session), ..DecisionDraft::session(Event::SessionOpen, "session_opened") }, &key).unwrap();
    let v = serde_json::to_value(&opened).unwrap();
    assert_eq!(v["event"], "session.open");
    assert_eq!(v["session"], serde_json::json!({"id": "ses_1", "max_steps": 4}));
    assert_eq!(s.decisions().unwrap(), [plain, opened]);
}
