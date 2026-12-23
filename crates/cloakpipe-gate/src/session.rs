//! Sessions: what a call is decided against.
//!
//! A [`Session`] is one task (the trusted context `one_of_context` values,
//! `{task.*}` placeholders and `taskId` come from). `--task-context` makes
//! the gate's *implicit* session, which has no id.
//!
//! Explicit sessions are opened through the admin API (`cloakpipe_mcp::admin`)
//! and live in a [`SessionStore`], tables of the state database that every
//! gate of the user shares:
//!
//! - A session is presented by its *token*, 256 random bits only the store's
//!   `create` returns; the table holds its SHA-256.
//! - The gate reads the row again on every call, so a changed task or a
//!   closed session applies to the next one, in every process.
//! - A session is live until it is closed, expires, or its parent's ends. An
//!   ended one keeps its row without the task context's values.

use crate::gate::Denial;
use cloakpipe_policy::{create_private, retry_busy};
use cloakpipe_release::v1::Limits;
use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::Duration;

/// One task a gate decides calls for.
#[derive(Clone, Default)]
pub struct Session {
    /// `None`: the implicit session.
    pub(crate) id: Option<String>,
    /// The trusted task context (never from the agent).
    pub(crate) task: Option<Value>,
    /// Why it may make no more calls (`budget_exceeded`, `loop_detected`).
    pub(crate) exhausted: Option<Denial>,
}

impl std::fmt::Debug for Session {
    /// The task context's values are never printed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session").field("id", &self.id).finish_non_exhaustive()
    }
}

impl Session {
    /// The explicit session `id` about `task`, an object with a non-empty
    /// string `taskId`: approvals and operation ids are bound to it.
    pub fn new(id: String, task: Value) -> Result<Self, String> {
        let session = Self { id: Some(id), task: Some(task), exhausted: None };
        match session.task_id() {
            Some(t) if !t.is_empty() => Ok(session),
            _ => Err("the task must be an object with a non-empty string taskId".into()),
        }
    }

    /// The session id; `None` for the implicit session.
    pub fn id(&self) -> Option<&str> {
        self.id.as_deref()
    }

    /// The task context's `taskId`.
    pub fn task_id(&self) -> Option<&str> {
        self.task.as_ref()?.get("taskId")?.as_str()
    }
}

/// The longest a session may last: 30 days.
pub const MAX_TTL_SECS: u64 = 30 * 86_400;

/// Why the store refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    /// The request cannot be a session (never quotes a task context value).
    Invalid(String),
    NotFound,
    /// The session exists, but not in a state (or with a task) that allows it.
    Conflict(&'static str),
    /// The database, or the evidence of the change, failed: nothing changed.
    Store(String),
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SessionError::Invalid(e) => write!(f, "{e}"),
            SessionError::NotFound => write!(f, "no such session"),
            SessionError::Conflict(e) => write!(f, "{e}"),
            SessionError::Store(e) => write!(f, "session store: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<rusqlite::Error> for SessionError {
    fn from(e: rusqlite::Error) -> Self {
        SessionError::Store(e.to_string())
    }
}

/// Where a session stands, as stored (an expired one is `active` until the
/// next open sweeps it: see [`SessionRow::live_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Active,
    /// A limit was reached: no more calls, until it is closed.
    Exhausted,
    Closed,
}

impl SessionState {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionState::Active => "active",
            SessionState::Exhausted => "exhausted",
            SessionState::Closed => "closed",
        }
    }
}

/// What the admin API opens.
pub struct NewSession {
    /// The release name whose gates take it.
    pub release: String,
    /// Who it is for: a label, authenticated by nobody yet.
    pub principal: Option<String>,
    /// A live session this one ends with.
    pub parent: Option<String>,
    /// The task context, with a `taskId`.
    pub task: Value,
    pub max_steps: Option<u64>,
    pub ttl_secs: u64,
}

/// A stored session (not `Debug`: `task` is never printed).
#[derive(Clone)]
pub struct SessionRow {
    pub id: String,
    pub release: String,
    pub principal: Option<String>,
    pub parent: Option<String>,
    pub task: Value,
    pub max_steps: Option<u64>,
    pub state: SessionState,
    /// Why it is not active.
    pub reason: Option<String>,
    /// Unix seconds, as `expires_at`.
    pub opened_at: i64,
    pub expires_at: i64,
}

impl SessionRow {
    pub fn task_id(&self) -> &str {
        self.task["taskId"].as_str().unwrap_or_default()
    }

    /// Why it may make no more calls, if so.
    pub(crate) fn exhausted(&self) -> Option<Denial> {
        (self.state == SessionState::Exhausted).then(|| exhausted(self.reason.as_deref()))
    }

    /// Whether it is neither closed nor expired (its parent may be).
    pub fn live_at(&self, now: i64) -> bool {
        self.state != SessionState::Closed && now < self.expires_at
    }
}

/// The sessions of a state database.
pub struct SessionStore {
    conn: Connection,
}

const COLUMNS: &str = "s.id, s.release, s.principal, s.parent, s.task, s.max_steps, s.state, s.reason, s.opened_at, s.expires_at";

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRow> {
    let corrupt = |i: usize, what: &str| rusqlite::Error::FromSqlConversionFailure(i, rusqlite::types::Type::Text, what.into());
    Ok(SessionRow {
        id: r.get(0)?,
        release: r.get(1)?,
        principal: r.get(2)?,
        parent: r.get(3)?,
        task: serde_json::from_str(&r.get::<_, String>(4)?).map_err(|_| corrupt(4, "the task is not JSON"))?,
        max_steps: r.get(5)?,
        state: match r.get::<_, String>(6)?.as_str() {
            "active" => SessionState::Active,
            "exhausted" => SessionState::Exhausted,
            "closed" => SessionState::Closed,
            _ => return Err(corrupt(6, "unrecognised session state")),
        },
        reason: r.get(7)?,
        opened_at: r.get(8)?,
        expires_at: r.get(9)?,
    })
}

fn get(conn: &Connection, id: &str) -> Result<Option<SessionRow>, SessionError> {
    Ok(conn.query_row(&format!("SELECT {COLUMNS} FROM sessions s WHERE s.id = ?1"), params![id], row).optional()?)
}

/// The session `id` and its ancestors, nearest first; `None` unless every
/// one of them is live.
fn live_chain(conn: &Connection, id: &str, now: i64) -> Result<Option<Vec<SessionRow>>, SessionError> {
    // A parent exists before its child and never changes: no cycles.
    let mut stmt = conn.prepare_cached(&format!(
        "WITH RECURSIVE chain(id, depth) AS (
             SELECT ?1, 0
             UNION ALL SELECT p.parent, depth + 1 FROM chain JOIN sessions p ON p.id = chain.id WHERE p.parent IS NOT NULL
         )
         SELECT {COLUMNS} FROM chain JOIN sessions s ON s.id = chain.id ORDER BY depth"
    ))?;
    let rows = stmt.query_map(params![id], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Some(rows).filter(|r| !r.is_empty() && r.iter().all(|s| s.live_at(now))))
}

/// A call to charge a session for.
pub(crate) struct Call<'a> {
    pub release: &'a str,
    pub tool: &'a str,
    pub fingerprint: &'a [u8; 32],
    /// The gate's manifest's.
    pub limits: &'a Limits,
    pub now: i64,
}

/// The id of the implicit session in a store of its own.
pub(crate) const IMPLICIT: &str = "implicit";

fn exhausted(reason: Option<&str>) -> Denial {
    match reason {
        Some("loop_detected") => Denial::LoopDetected,
        _ => Denial::BudgetExceeded,
    }
}

/// The first limit of `chain` that leaves no room for `call`, and whose it
/// is. A chain is of one release, so the manifest's limits hold for all of
/// it; a session's own can only lower them.
fn limit_reached<'a>(conn: &Connection, chain: &'a [SessionRow], call: &Call<'_>) -> Result<Option<(&'a SessionRow, Denial)>, SessionError> {
    let reached = |sql: &str, args: &[&dyn rusqlite::ToSql], max: Option<u64>| -> Result<bool, SessionError> {
        let Some(max) = max else { return Ok(false) };
        let used: u64 = conn.prepare_cached(sql)?.query_row(args, |r| r.get(0))?;
        Ok(used >= max)
    };
    for s in chain {
        if s.state == SessionState::Exhausted {
            return Ok(Some((s, exhausted(s.reason.as_deref()))));
        }
        let max_steps = [s.max_steps, call.limits.max_steps].into_iter().flatten().min();
        if reached("SELECT count(*) FROM session_calls WHERE session = ?1", &[&s.id], max_steps)?
            || reached(
                "SELECT count(*) FROM session_calls WHERE session = ?1 AND tool = ?2",
                &[&s.id, &call.tool],
                call.limits.max_calls.get(call.tool).copied(),
            )?
        {
            return Ok(Some((s, Denial::BudgetExceeded)));
        }
    }
    if let Some(repeats) = call.limits.max_repeats {
        let since = call.now.saturating_sub(i64::try_from(repeats.window_secs).unwrap_or(i64::MAX));
        let sql = "SELECT count(*) FROM session_calls WHERE session = ?1 AND at > ?2 AND fingerprint = ?3";
        if reached(sql, &[&chain[0].id, &since, &&call.fingerprint[..]], Some(repeats.max))? {
            return Ok(Some((&chain[0], Denial::LoopDetected)));
        }
    }
    Ok(None)
}

/// End a session: its calls and its context's values go, the row stays as a
/// record.
fn end(tx: &Transaction<'_>, s: &SessionRow, reason: &str) -> Result<(), SessionError> {
    tx.execute(
        "UPDATE sessions SET state = 'closed', reason = ?2, task = ?3 WHERE id = ?1",
        params![s.id, reason, json!({ "taskId": s.task_id() }).to_string()],
    )?;
    tx.execute("DELETE FROM session_calls WHERE session = ?1", params![s.id])?;
    Ok(())
}

fn random_hex(bytes: usize) -> String {
    let mut raw = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    raw.iter().map(|b| format!("{b:02x}")).collect()
}

impl NewSession {
    fn check(&self) -> Result<(), SessionError> {
        let invalid = |e: &str| Err(SessionError::Invalid(e.into()));
        Session::new(String::new(), self.task.clone()).map_err(SessionError::Invalid)?;
        if self.release.trim().is_empty() {
            return invalid("release is empty");
        }
        if self.principal.as_ref().is_some_and(|p| p.trim().is_empty() || p.len() > 256 || p.chars().any(char::is_control)) {
            return invalid("principal must be 1 to 256 bytes without control characters");
        }
        if self.max_steps.is_some_and(|n| n == 0 || i64::try_from(n).is_err()) {
            return invalid("max_steps must be at least 1");
        }
        if !(1..=MAX_TTL_SECS).contains(&self.ttl_secs) {
            return invalid("ttl must be between 1s and 30d");
        }
        Ok(())
    }
}

impl SessionStore {
    /// Open (creating if needed) the state database at `path`. It holds task
    /// contexts, so it becomes readable by its owner only, also when an
    /// earlier version left it open to others.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SessionError> {
        let path = path.as_ref();
        let private = |e: std::io::Error| SessionError::Store(format!("cannot make {} private: {e}", path.display()));
        create_private(path).map_err(private)?;
        #[cfg(unix)]
        for suffix in ["", "-wal", "-shm"] {
            use std::os::unix::fs::PermissionsExt;
            let mut file = path.as_os_str().to_owned();
            file.push(suffix);
            match std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(private(e)),
                _ => {}
            }
        }
        // Several gates may open a new database at once.
        let conn = retry_busy(|| {
            let conn = Connection::open(path)?;
            conn.busy_timeout(Duration::from_secs(5))?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            Ok(conn)
        })?;
        // What is deleted or overwritten is a task context: zero it.
        conn.pragma_update(None, "secure_delete", true)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                token_hash BLOB NOT NULL UNIQUE,
                release TEXT NOT NULL,
                principal TEXT,
                parent TEXT REFERENCES sessions(id),
                task TEXT NOT NULL,
                max_steps INTEGER,
                state TEXT NOT NULL,
                reason TEXT,
                opened_at INTEGER NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_parent ON sessions (parent);
            CREATE TABLE IF NOT EXISTS session_calls (
                charge TEXT NOT NULL,
                session TEXT NOT NULL REFERENCES sessions(id),
                tool TEXT NOT NULL,
                fingerprint BLOB NOT NULL,
                at INTEGER NOT NULL,
                PRIMARY KEY (charge, session)
            );
            CREATE INDEX IF NOT EXISTS session_calls_by_session ON session_calls (session, at);",
        )?;
        Ok(Self { conn })
    }

    /// The calls of a gate's implicit session, kept in memory: they are
    /// forgotten when the gate stops, as the session is.
    pub(crate) fn implicit(release: &str) -> Result<Self, SessionError> {
        let store = Self::open(":memory:")?;
        store.conn.execute(
            "INSERT INTO sessions (id, token_hash, release, task, state, opened_at, expires_at) VALUES (?1, x'', ?2, '{}', 'active', 0, ?3)",
            params![IMPLICIT, release, i64::MAX],
        )?;
        Ok(store)
    }

    /// Charge the session `id` and its ancestors for `call`, about to be
    /// forwarded: the charge's id, and the limit it reached if any. Checking
    /// and counting are one transaction, so the limits hold across every
    /// gate that shares the database.
    ///
    /// With `enforce`, a call over a limit is not charged (no id), and the
    /// session whose limit it is, is exhausted. Without, it is charged and
    /// the limit only reported. A session that ended meanwhile is neither.
    pub(crate) fn charge(&mut self, id: &str, call: &Call<'_>, enforce: bool) -> Result<(Option<String>, Option<Denial>), SessionError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let chain = live_chain(&tx, id, call.now)?.filter(|c| c[0].release == call.release);
        let Some(chain) = chain else { return Ok((None, Some(Denial::SessionInvalid))) };
        let finding = limit_reached(&tx, &chain, call)?;
        if let (Some((s, denial)), true) = (&finding, enforce) {
            tx.execute(
                "UPDATE sessions SET state = 'exhausted', reason = ?2 WHERE id = ?1 AND state = 'active'",
                params![s.id, denial.code()],
            )?;
            tx.commit()?;
            return Ok((None, Some(denial.clone())));
        }
        let charge = random_hex(16);
        for s in &chain {
            tx.execute(
                "INSERT INTO session_calls (charge, session, tool, fingerprint, at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![charge, s.id, call.tool, &call.fingerprint[..], call.now],
            )?;
        }
        tx.commit()?;
        Ok((Some(charge), finding.map(|(_, d)| d)))
    }

    /// Withdraw a charge for a call that was not forwarded after all.
    pub(crate) fn uncharge(&self, charge: &str) -> Result<(), SessionError> {
        self.conn.execute("DELETE FROM session_calls WHERE charge = ?1", params![charge])?;
        Ok(())
    }

    /// Whether [`Self::charge`] would refuse `call` now, changing nothing.
    pub(crate) fn limit_reached(&self, id: &str, call: &Call<'_>) -> Result<Option<Denial>, SessionError> {
        let Some(chain) = live_chain(&self.conn, id, call.now)? else { return Ok(Some(Denial::SessionInvalid)) };
        Ok(limit_reached(&self.conn, &chain, call)?.map(|(_, d)| d))
    }

    /// Open a session at `now` (unix seconds): its row and its token, which
    /// is not kept. A child ends with its parent at the latest. `evidence`
    /// records the opening inside the transaction: if it fails, there is no
    /// session.
    pub fn create(
        &mut self,
        new: NewSession,
        now: i64,
        evidence: impl FnOnce(&SessionRow) -> Result<(), String>,
    ) -> Result<(SessionRow, String), SessionError> {
        new.check()?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Expired sessions end here, so their contexts do not pile up.
        let expired = {
            let mut stmt = tx.prepare(&format!("SELECT {COLUMNS} FROM sessions s WHERE s.state != 'closed' AND s.expires_at <= ?1"))?;
            let rows = stmt.query_map(params![now], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for s in &expired {
            end(&tx, s, "expired")?;
        }
        let mut expires_at = now + new.ttl_secs as i64;
        if let Some(parent) = &new.parent {
            let chain = live_chain(&tx, parent, now)?.ok_or_else(|| SessionError::Invalid("parent is not a live session".into()))?;
            // Its gate must know the parent's manifest to hold its limits.
            if chain[0].release != new.release {
                return Err(SessionError::Invalid("parent is a session of another release".into()));
            }
            expires_at = expires_at.min(chain[0].expires_at);
        }
        let token = format!("cps_{}", random_hex(32));
        let s = SessionRow {
            id: format!("ses_{}", random_hex(16)),
            release: new.release,
            principal: new.principal,
            parent: new.parent,
            task: new.task,
            max_steps: new.max_steps,
            state: SessionState::Active,
            reason: None,
            opened_at: now,
            expires_at,
        };
        tx.execute(
            "INSERT INTO sessions (id, token_hash, release, principal, parent, task, max_steps, state, opened_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9)",
            params![s.id, &Sha256::digest(token.as_bytes())[..], s.release, s.principal, s.parent, s.task.to_string(), s.max_steps, now, expires_at],
        )?;
        evidence(&s).map_err(SessionError::Store)?;
        tx.commit()?;
        if !expired.is_empty() {
            self.forget_wal();
        }
        Ok((s, token))
    }

    /// Take a wiped context out of the WAL, too: its frames hold the pages
    /// as they were.
    fn forget_wal(&self) {
        // Busy after the timeout: another gate is still reading.
        match self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, bool>(0)) {
            Ok(false) => {}
            Ok(true) => tracing::warn!("state database busy: a wiped task context stays in its -wal file until the next session change"),
            Err(e) => tracing::warn!(error = %e, "state database not checkpointed: a wiped task context may stay in its -wal file"),
        }
    }

    /// The live session of `release` that `token` is for.
    pub fn resolve(&self, token: &str, release: &str, now: i64) -> Result<Option<String>, SessionError> {
        let id: Option<String> = self
            .conn
            .query_row("SELECT id FROM sessions WHERE token_hash = ?1", params![&Sha256::digest(token.as_bytes())[..]], |r| r.get(0))
            .optional()?;
        let Some(id) = id else { return Ok(None) };
        Ok(self.live(&id, release, now)?.map(|s| s.id))
    }

    /// The session `id` of `release` as it stands, while it and its
    /// ancestors are live. It is exhausted if any of them is.
    pub fn live(&self, id: &str, release: &str, now: i64) -> Result<Option<SessionRow>, SessionError> {
        let Some(chain) = live_chain(&self.conn, id, now)?.filter(|c| c[0].release == release) else { return Ok(None) };
        let spent = chain.iter().find(|s| s.state == SessionState::Exhausted);
        let (state, reason) = spent.map(|s| (s.state, s.reason.clone())).unwrap_or((SessionState::Active, None));
        Ok(chain.first().cloned().map(|s| SessionRow { state, reason, ..s }))
    }

    pub fn get(&self, id: &str) -> Result<Option<SessionRow>, SessionError> {
        get(&self.conn, id)
    }

    /// The sessions neither closed nor expired, oldest first.
    pub fn list(&self, now: i64) -> Result<Vec<SessionRow>, SessionError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM sessions s WHERE s.state != 'closed' AND s.expires_at > ?1 ORDER BY s.opened_at, s.rowid"
        ))?;
        let rows = stmt.query_map(params![now], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Replace a session's task context; its `taskId` stays, as operation ids
    /// derive from it and a completed side effect could run again under
    /// another. `evidence` as for [`Self::create`].
    pub fn set_task(
        &mut self,
        id: &str,
        task: Value,
        now: i64,
        evidence: impl FnOnce(&SessionRow) -> Result<(), String>,
    ) -> Result<SessionRow, SessionError> {
        Session::new(String::new(), task.clone()).map_err(SessionError::Invalid)?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut s = get(&tx, id)?.ok_or(SessionError::NotFound)?;
        if !s.live_at(now) {
            return Err(SessionError::Conflict("the session has ended"));
        }
        if task["taskId"] != s.task["taskId"] {
            return Err(SessionError::Conflict("a session's taskId cannot change: open another session"));
        }
        s.task = task;
        tx.execute("UPDATE sessions SET task = ?2 WHERE id = ?1", params![id, s.task.to_string()])?;
        evidence(&s).map_err(SessionError::Store)?;
        tx.commit()?;
        self.forget_wal();
        Ok(s)
    }

    /// Close a session and the ones opened under it. Returns those this
    /// closed, `id` first: none if it was closed already.
    pub fn close(&mut self, id: &str) -> Result<Vec<SessionRow>, SessionError> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        get(&tx, id)?.ok_or(SessionError::NotFound)?;
        let open = {
            let mut stmt = tx.prepare(&format!(
                "WITH RECURSIVE tree(id, depth) AS (
                     SELECT ?1, 0
                     UNION ALL SELECT c.id, depth + 1 FROM tree JOIN sessions c ON c.parent = tree.id
                 )
                 SELECT {COLUMNS} FROM tree JOIN sessions s ON s.id = tree.id WHERE s.state != 'closed' ORDER BY depth"
            ))?;
            let rows = stmt.query_map(params![id], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        for s in &open {
            end(&tx, s, if s.id == id { "closed" } else { "parent_closed" })?;
        }
        tx.commit()?;
        if !open.is_empty() {
            self.forget_wal();
        }
        Ok(open)
    }
}
