//! The session store: tokens, tasks, lifetimes (docs/SESSIONS.md).

use cloakpipe_gate::session::{NewSession, SessionError, SessionRow, SessionState, SessionStore};
use cloakpipe_gate::{Denial, GateConfigError, GateMode, ToolGate};
use cloakpipe_release::v1::Manifest;
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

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

// ── budgets ─────────────────────────────────────────────────────────────

fn limited(dir: &Path, mode: GateMode, limits: &str) -> ToolGate {
    let m = Manifest::parse_str(&format!("{MANIFEST}{limits}"), Path::new(".")).unwrap();
    ToolGate::from_manifest(mode, &m).with_sessions(open(dir), None).unwrap()
}

/// One forwarded call of `id`'s: what charging it came to.
fn charge(g: &ToolGate, id: &str, n: i64, at: i64) -> Option<Denial> {
    let now = chrono::DateTime::from_timestamp(at, 0).unwrap().to_rfc3339();
    let s = g.session(Some(id), at).unwrap();
    g.charge(&s, "send_email", Some(&json!({"n": n})), &now).unwrap().refusal.map(|(d, _)| d)
}

/// 16 threads, each a gate with its own connection, call until refused.
fn hammer(dir: &Path, ids: &[&str]) -> Vec<usize> {
    let counts: Vec<AtomicUsize> = ids.iter().map(|_| AtomicUsize::new(0)).collect();
    std::thread::scope(|scope| {
        for t in 0..16 {
            let counts = &counts;
            scope.spawn(move || {
                let g = limited(dir, GateMode::Enforce, "");
                let i = t % ids.len();
                for n in 0..40 {
                    if charge(&g, ids[i], n, NOW).is_some() {
                        break;
                    }
                    counts[i].fetch_add(1, Ordering::SeqCst);
                }
            });
        }
    });
    counts.into_iter().map(AtomicUsize::into_inner).collect()
}

#[test]
fn a_budget_holds_exactly_across_connections() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let budget = |id: &str, parent: Option<String>, max_steps| NewSession { max_steps, parent, ..new(id) };
    let (alone, _) = create(&mut s, budget("t-1", None, Some(40)));
    assert_eq!(hammer(dir.path(), &[&alone.id]), [40]);
    let row = s.get(&alone.id).unwrap().unwrap();
    assert_eq!((row.state, row.reason.as_deref()), (SessionState::Exhausted, Some("budget_exceeded")));

    // Two children share their parent's budget, and the smaller of theirs.
    let (parent, _) = create(&mut s, budget("t-2", None, Some(40)));
    let (one, _) = create(&mut s, budget("t-3", Some(parent.id.clone()), Some(10)));
    let (two, _) = create(&mut s, budget("t-4", Some(parent.id.clone()), None));
    let used = hammer(dir.path(), &[&one.id, &two.id]);
    assert_eq!(used.iter().sum::<usize>(), 40, "{used:?}");
    assert!(used[0] <= 10, "{used:?}");
    // A new child brings no new budget, nor does ending the old ones.
    s.close(&one.id).unwrap();
    s.close(&two.id).unwrap();
    let (three, _) = create(&mut s, budget("t-5", Some(parent.id.clone()), None));
    assert_eq!(charge(&limited(dir.path(), GateMode::Enforce, ""), &three.id, 1, NOW), Some(Denial::BudgetExceeded));
}

#[test]
fn a_session_can_lower_the_manifests_limits_not_raise_them() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let g = limited(dir.path(), GateMode::Enforce, "loop: { max_steps: 3 }\n");
    for (own, expected) in [(None, 3), (Some(2), 2), (Some(100), 3)] {
        let (row, _) = create(&mut s, NewSession { max_steps: own, ..new("t-1") });
        let allowed = (0..10).take_while(|n| charge(&g, &row.id, *n, NOW).is_none()).count();
        assert_eq!(allowed, expected, "{own:?}");
    }
}

#[test]
fn a_tool_has_its_own_budget() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (row, _) = create(&mut s, new("t-1"));
    let g = limited(dir.path(), GateMode::Enforce, "    max_calls: 2\n  other: {}\n");
    let session = g.session(Some(&row.id), NOW).unwrap();
    let now = chrono::DateTime::from_timestamp(NOW, 0).unwrap().to_rfc3339();
    assert!(g.charge(&session, "other", None, &now).unwrap().refusal.is_none());
    assert_eq!((0..3).map(|n| charge(&g, &row.id, n, NOW)).collect::<Vec<_>>(), [None, None, Some(Denial::BudgetExceeded)]);
}

#[test]
fn a_repeated_call_is_a_loop_within_the_window() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let g = limited(dir.path(), GateMode::Enforce, "loop: { max_repeats: 3, repeat_window: 1m }\n");
    let (row, _) = create(&mut s, new("t-1"));
    for i in 0..3 {
        assert_eq!(charge(&g, &row.id, 7, NOW + i), None);
        assert_eq!(charge(&g, &row.id, 100 + i, NOW + i), None, "other arguments are another call");
    }
    // The first has left the window, so there is room for one more.
    assert_eq!(charge(&g, &row.id, 7, NOW + 60), None);
    assert_eq!(charge(&g, &row.id, 7, NOW + 60), Some(Denial::LoopDetected));
    // The session is stopped, whatever it calls next and however long after.
    assert_eq!(charge(&g, &row.id, 8, NOW + 300), Some(Denial::LoopDetected));
    let session = g.session(Some(&row.id), NOW + 300).unwrap();
    assert_eq!(g.authorize_in(&session, "send_email", None, "2027-01-15T08:00:00Z").err(), Some(Denial::LoopDetected));
}

#[test]
fn shadow_mode_reports_a_limit_and_stops_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (row, _) = create(&mut s, NewSession { max_steps: Some(1), ..new("t-1") });
    let g = limited(dir.path(), GateMode::Shadow, "");
    let found: Vec<_> = (0..3).map(|n| charge(&g, &row.id, n, NOW)).collect();
    assert_eq!(found, [None, Some(Denial::BudgetExceeded), Some(Denial::BudgetExceeded)]);
    assert_eq!(s.get(&row.id).unwrap().unwrap().state, SessionState::Active);
}

#[test]
fn a_session_closed_since_it_was_read_is_not_charged() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    for mode in [GateMode::Enforce, GateMode::Shadow] {
        let (row, _) = create(&mut s, new("t-1"));
        let g = limited(dir.path(), mode, "");
        let session = g.session(Some(&row.id), NOW).unwrap();
        s.close(&row.id).unwrap();
        let charged = g.charge(&session, "send_email", None, "2027-01-15T08:00:00Z").unwrap();
        assert_eq!((charged.id, charged.refusal), (None, Some((Denial::SessionInvalid, true))));
    }
}

#[test]
fn a_child_is_of_its_parents_release() {
    // Its calls are decided by a gate that does not know the parent's
    // manifest, so the parent's limits would not hold for them.
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    let (parent, _) = create(&mut s, new("t-1"));
    let child = NewSession { release: "refunds".into(), parent: Some(parent.id), ..new("t-2") };
    assert!(matches!(s.create(child, NOW, |_| Ok(())), Err(SessionError::Invalid(_))));
}

#[test]
fn a_context_no_longer_in_force_is_gone_from_the_disk() {
    let dir = tempfile::tempdir().unwrap();
    let mut s = open(dir.path());
    // A gate's connection stays open: the WAL is not removed by closing.
    let _gate = limited(dir.path(), GateMode::Enforce, "");
    let on_disk = |needle: &str| {
        std::fs::read_dir(dir.path()).unwrap().any(|f| {
            let bytes = std::fs::read(f.unwrap().path()).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
        })
    };
    let big = |marker: &str| json!({"taskId": "t-1", "notes": marker.repeat(2000)});
    let session = |marker: &str| NewSession { task: big(marker), ..new("t-1") };
    let (changed, _) = create(&mut s, session("first-context"));
    assert!(on_disk("first-context"));
    s.set_task(&changed.id, big("second-context"), NOW, |_| Ok(())).unwrap();
    assert!(!on_disk("first-context"), "replaced");
    s.close(&changed.id).unwrap();
    assert!(!on_disk("second-context"), "closed");
    create(&mut s, session("third-context"));
    s.create(new("t-2"), NOW + 601, |_| Ok(())).unwrap();
    assert!(!on_disk("third-context"), "expired and swept");
}
