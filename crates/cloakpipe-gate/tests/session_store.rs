//! The session store: tokens, tasks, lifetimes (docs/SESSIONS.md).

use cloakpipe_gate::session::{NewSession, SessionError, SessionRow, SessionState, SessionStore};
use cloakpipe_gate::{Denial, GateConfigError, GateMode, ToolGate};
use cloakpipe_release::v1::Manifest;
use serde_json::{json, Value};
use std::path::Path;

const NOW: i64 = 1_800_000_000;

fn open(dir: &Path) -> SessionStore {
    SessionStore::open(dir.join("state.db")).unwrap()
}

fn task(id: &str) -> Value {
    json!({"taskId": id, "ticket": {"email": "dana@customer.example"}})
}

fn new(id: &str) -> NewSession {
    NewSession { release: "support".into(), principal: Some("agent:bot".into()), parent: None, task: task(id), max_steps: None, ttl_secs: 600 }
}

fn create(s: &mut SessionStore, new: NewSession) -> (SessionRow, String) {
    s.create(new, NOW, |_| Ok(())).unwrap()
}

#[test]
fn a_token_finds_its_session_and_is_never_stored() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (row, token) = create(&mut s, new("t-1"));
    let (other, second) = create(&mut s, new("t-1"));
    assert!(token.starts_with("cps_") && token.len() == 68, "256 random bits");
    assert!(token != second && row.id != other.id);
    assert_eq!(s.resolve(&token, "support", NOW).unwrap().as_deref(), Some(row.id.as_str()));
    // Another release's gate, a wrong token, the id itself.
    assert_eq!(s.resolve(&token, "refunds", NOW).unwrap(), None);
    for bad in ["", "cps_", &token[..67], row.id.as_str()] {
        assert_eq!(s.resolve(bad, "support", NOW).unwrap(), None, "{bad}");
    }
    drop(s);
    for file in std::fs::read_dir(dir.path()).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap();
        assert!(!bytes.windows(token.len()).any(|w| w == token.as_bytes()));
        assert!(!bytes.windows(64).any(|w| w == &token.as_bytes()[4..]));
    }
}

#[cfg(unix)]
#[test]
fn the_database_is_the_owners_alone() {
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("state.db");
    drop(cloakpipe_gate::Counters::open(&path).unwrap());
    assert_eq!(mode(&path), 0o600, "the counters create it, too");
    // One an earlier version left open to others holds task contexts now.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let mut s = open(dir.path());
    create(&mut s, new("t-1"));
    for file in std::fs::read_dir(dir.path()).unwrap() {
        let file = file.unwrap().path();
        assert_eq!(mode(&file), 0o600, "{}", file.display());
    }
}

#[test]
fn a_session_ends_when_closed_or_expired_or_when_its_parent_does() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (parent, _) = create(&mut s, new("t-1"));
    let (child, token) = create(&mut s, NewSession { parent: Some(parent.id.clone()), ttl_secs: 6000, ..new("t-2") });
    assert_eq!(child.expires_at, parent.expires_at, "no longer than its parent");
    assert!(s.live(&child.id, "support", NOW).unwrap().is_some());
    assert!(s.live(&child.id, "support", child.expires_at).unwrap().is_none(), "expired");
    let closed: Vec<String> = s.close(&parent.id).unwrap().into_iter().map(|r| r.id).collect();
    assert_eq!(closed, [parent.id.clone(), child.id.clone()]);
    let c = s.get(&child.id).unwrap().unwrap();
    assert_eq!((c.state, c.reason.as_deref(), c.task), (SessionState::Closed, Some("parent_closed"), json!({"taskId": "t-2"})));
    assert!(s.live(&child.id, "support", NOW).unwrap().is_none());
    assert_eq!(s.resolve(&token, "support", NOW).unwrap(), None);
    // No child of an ended session, or of none.
    for parent in [parent.id.clone(), "ses_none".into()] {
        let err = s.create(NewSession { parent: Some(parent), ..new("t-3") }, NOW, |_| Ok(())).err().unwrap();
        assert!(matches!(err, SessionError::Invalid(_)), "{err}");
    }
    // Ending keeps the row, not the context.
    let closed = s.get(&parent.id).unwrap().unwrap();
    assert_eq!((closed.state, closed.task), (SessionState::Closed, json!({"taskId": "t-1"})));
    assert!(s.close(&parent.id).unwrap().is_empty(), "closing twice changes nothing");
    assert!(matches!(s.close("ses_none"), Err(SessionError::NotFound)));
    // The next open sweeps what expired.
    create(&mut s, new("t-4"));
    let later = NOW + 601;
    s.create(new("t-5"), later, |_| Ok(())).unwrap();
    let listed: Vec<String> = s.list(later).unwrap().iter().map(|r| r.task_id().to_string()).collect();
    assert_eq!(listed, ["t-5"]);
}

#[test]
fn the_task_can_change_but_not_its_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (row, _) = create(&mut s, new("t-1"));
    let changed = json!({"taskId": "t-1", "ticket": {"email": "eve@customer.example"}});
    s.set_task(&row.id, changed.clone(), NOW, |_| Ok(())).unwrap();
    assert_eq!(s.live(&row.id, "support", NOW).unwrap().unwrap().task, changed);
    assert!(matches!(s.set_task(&row.id, task("t-2"), NOW, |_| Ok(())), Err(SessionError::Conflict(_))));
    assert!(matches!(s.set_task(&row.id, json!({}), NOW, |_| Ok(())), Err(SessionError::Invalid(_))));
    assert!(matches!(s.set_task("ses_none", task("t-1"), NOW, |_| Ok(())), Err(SessionError::NotFound)));
    s.close(&row.id).unwrap();
    assert!(matches!(s.set_task(&row.id, task("t-1"), NOW, |_| Ok(())), Err(SessionError::Conflict(_))));
}

#[test]
fn what_cannot_be_recorded_does_not_happen() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    assert!(matches!(s.create(new("t-1"), NOW, |_| Err("disk full".into())), Err(SessionError::Store(_))));
    assert!(s.list(NOW).unwrap().is_empty());
    let (row, _) = create(&mut s, new("t-1"));
    assert!(s.set_task(&row.id, json!({"taskId": "t-1"}), NOW, |_| Err("disk full".into())).is_err());
    assert_eq!(s.get(&row.id).unwrap().unwrap().task, task("t-1"));
}

#[test]
fn bad_sessions_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    for bad in [
        NewSession { task: json!({"ticket": 1}), ..new("t") },
        NewSession { release: " ".into(), ..new("t") },
        NewSession { principal: Some("".into()), ..new("t") },
        NewSession { principal: Some("a\nb".into()), ..new("t") },
        NewSession { max_steps: Some(0), ..new("t") },
        NewSession { ttl_secs: 0, ..new("t") },
        NewSession { ttl_secs: u64::MAX, ..new("t") },
    ] {
        assert!(matches!(s.create(bad, NOW, |_| Ok(())), Err(SessionError::Invalid(_))));
    }
}

const MANIFEST: &str = r#"
release: support
version: "1"
tools:
  send_email:
    args: { to: { type: string, one_of_context: ["ticket.email"], required: true } }
"#;

fn gate() -> ToolGate {
    ToolGate::from_manifest(GateMode::Enforce, &Manifest::parse_str(MANIFEST, Path::new(".")).unwrap())
}

#[test]
fn a_gate_with_sessions_has_no_implicit_one() {
    let dir = tempfile::tempdir().unwrap();
    let now = chrono::Utc::now().timestamp();
    let mut s = open(dir.path());
    let (row, token) = s.create(new("t-1"), now, |_| Ok(())).unwrap();
    let g = gate().with_sessions(open(dir.path()), None).unwrap();
    assert_eq!(g.session(None, now).err(), Some(Denial::SessionInvalid));
    assert_eq!(g.session(Some("ses_none"), now).err(), Some(Denial::SessionInvalid));
    assert_eq!(g.resolve_session(&token, now), Ok(row.id.clone()));
    assert_eq!(g.session(Some(&row.id), now).unwrap().task_id(), Some("t-1"));
    s.close(&row.id).unwrap();
    assert_eq!(g.session(Some(&row.id), now).err(), Some(Denial::SessionInvalid), "at once");
    assert_eq!(Denial::SessionInvalid.code(), "session_invalid");

    // A gate without sessions takes no session: its limits would not apply.
    let plain = gate().with_task_context(Some(task("t-9"))).unwrap();
    assert!(plain.session(None, now).unwrap().id().is_none());
    assert_eq!(plain.session(Some(&row.id), now).err(), Some(Denial::SessionInvalid));
    assert_eq!(plain.resolve_session(&token, now), Err(Denial::SessionInvalid));
    // And no gate has both.
    assert_eq!(plain.with_sessions(open(dir.path()), None).err(), Some(GateConfigError::TaskContextWithSessions));
}
