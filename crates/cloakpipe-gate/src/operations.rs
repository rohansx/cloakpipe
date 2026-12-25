//! Operation identity and outcome states for side-effecting tool calls.
//!
//! A contract tool with `sideEffect: true` runs under a durable coordinator:
//! every call is an *operation* (its id comes from the approval receipt, or
//! is derived from the task and the call, see
//! [`cloakpipe_release::action::derive_operation_id`]) whose state lives in a
//! SQLite table the operator owns:
//!
//! ```sql
//! operations(operation_id TEXT PRIMARY KEY, tool TEXT, call_digest BLOB,
//!            state TEXT, result TEXT, updated_at TEXT, result_masked INTEGER,
//!            budget_key TEXT, amount INTEGER, derived_id TEXT)
//! ```
//!
//! `call_digest` is the call's fingerprint and `result` the result JSON the
//! tool returned: local operator state, never ledger content.
//! `result_masked` is 1 when the result was stored under the PII transform
//! (`mcp-proxy --transform pii`), so it holds pseudonym tokens that only the
//! vault can rehydrate. A row an earlier version wrote (that version always
//! masked) has it NULL and counts as masked when it holds a result
//! ([`OperationStore::masked_results`]). A one-row table
//! `operation_id_key(id, key)` holds the database's random key for derived
//! operation ids ([`OperationStore::operation_id_key`]), and
//! `operation_origin(operation_id, task_id, session)` whose call each
//! operation was ([`OperationStore::origin`]).
//!
//! A call to a tool with a `budget:` also stores `budget_key` (keyed, see
//! [`cloakpipe_release::action::derive_budget_key`]) and `amount` on its
//! row, so the row is the call's reservation: [`OperationStore::budget_spent`]
//! sums the rows that ran or may have run (`done`, `in_flight`, `unknown`).
//! Such a row also stores `derived_id`, the id the call has without an
//! approval receipt: a receipt can name the operation otherwise, and whether
//! a budgeted call needs one changes as the total moves, so a retry is
//! recognised by its derived id ([`OperationStore::known_as`]) whichever id
//! it first ran under.
//!
//! States: `in_flight` (forwarded, no reply yet), `done` (replied with a
//! result; replayed on a retry, never re-executed), `failed` (an error
//! reply; may be retried), `unknown` (the upstream went away before
//! replying: the effect may or may not have happened, so a retry is refused
//! until an operator reconciles it) and `not_applied` (reconciled as not
//! having happened; may be retried).
//!
//! One gate per operations database: a gate starting up takes an exclusive
//! OS lock on `<db>.lock` for as long as it runs, then marks every row left
//! `in_flight` as `unknown` ([`OperationStore::recover`]). A second gate on
//! the same database is refused instead of demoting the first one's live
//! operations; `operations list` and `operations reconcile` take no lock.

use rand::RngCore;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Where an operation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationState {
    InFlight,
    Done,
    Failed,
    Unknown,
    NotApplied,
}

impl OperationState {
    /// The stable name stored in the table and recorded as `operation_state`.
    pub fn as_str(&self) -> &'static str {
        match self {
            OperationState::InFlight => "in_flight",
            OperationState::Done => "done",
            OperationState::Failed => "failed",
            OperationState::Unknown => "unknown",
            OperationState::NotApplied => "not_applied",
        }
    }
}

impl std::fmt::Display for OperationState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for OperationState {
    type Err = OperationsError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s {
            "in_flight" => OperationState::InFlight,
            "done" => OperationState::Done,
            "failed" => OperationState::Failed,
            "unknown" => OperationState::Unknown,
            "not_applied" => OperationState::NotApplied,
            other => return Err(OperationsError(format!("unrecognised operation state {other:?}"))),
        })
    }
}

/// One row of the operations table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationRow {
    pub operation_id: String,
    pub tool: String,
    pub call_digest: [u8; 32],
    pub state: OperationState,
    /// The result JSON of a `done` operation the gate saw complete.
    pub result: Option<String>,
    /// Whether `result` was stored under the PII transform (holds pseudonym
    /// tokens): replaying it needs the vault.
    pub result_masked: bool,
    /// RFC 3339 time of the last change.
    pub updated_at: String,
}

/// What to do with a call, decided in one `BEGIN IMMEDIATE` transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Begin {
    /// New (or retryable) operation, now `in_flight`: forward the call.
    Forward,
    /// Already `done`: answer with the stored result instead of forwarding.
    /// `None` when an operator reconciled it as done. `masked`: the result
    /// holds pseudonym tokens (stored under the PII transform).
    Replay { result: Option<String>, masked: bool },
    /// The operation id names a different call, or another task's.
    Conflict,
    /// The operation is `in_flight` or `unknown`: an operator must
    /// reconcile it before the call may run again.
    ReconcileBeforeRetry(OperationState),
    /// The call was taken for an operation that ran, and it no longer is
    /// one (it failed or was reconciled meanwhile): nothing was started, and
    /// the call must be decided again.
    Released,
}

/// Whose call an operation was: recorded when it starts, so that what a lost
/// process left is recorded for its own task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Origin {
    pub task_id: Option<String>,
    /// The session id; `None` for the implicit session.
    pub session: Option<String>,
}

impl Origin {
    /// Whether a call of this origin's may be given the stored result of an
    /// operation `started` by another call: only within one task, as the
    /// result is the task's. What an earlier version started names no task,
    /// and is the implicit session's, the only kind it had.
    fn may_replay(&self, started: Option<&Origin>) -> bool {
        match started {
            Some(o) => o.task_id == self.task_id,
            None => self.session.is_none(),
        }
    }
}

fn origin_of(conn: &Connection, operation_id: &str) -> Result<Option<Origin>, OperationsError> {
    Ok(conn
        .query_row("SELECT task_id, session FROM operation_origin WHERE operation_id = ?1", params![operation_id], |r| {
            Ok(Origin { task_id: r.get(0)?, session: r.get(1)? })
        })
        .optional()?)
}

/// A storage failure (unreadable database, unrecognised state).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationsError(pub String);

impl std::fmt::Display for OperationsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "operations store: {}", self.0)
    }
}

impl std::error::Error for OperationsError {}

impl From<rusqlite::Error> for OperationsError {
    fn from(e: rusqlite::Error) -> Self {
        OperationsError(e.to_string())
    }
}

/// Why `reconcile` refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconcileError {
    /// No such operation.
    NotFound,
    /// The operation is not `unknown` or `in_flight`.
    NotPending(OperationState),
    /// The operation is `in_flight` and `force` was not given: a running
    /// gate may still receive its reply.
    InFlight,
    /// The outcome is not `done` or `not_applied`.
    BadOutcome,
    /// The evidence for the reconciliation could not be written; nothing
    /// changed.
    Evidence(String),
    Store(OperationsError),
}

impl std::fmt::Display for ReconcileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ReconcileError::NotFound => write!(f, "no such operation"),
            ReconcileError::NotPending(s) => {
                write!(f, "the operation is {s}; only an unknown or in_flight operation can be reconciled")
            }
            ReconcileError::InFlight => write!(
                f,
                "the operation is in_flight: a running gate may still be waiting for its reply, and a verdict \
                 now can contradict what the tool actually did. Check that no gate is running for this \
                 operation (or that the tool's system of record is final), then pass --force"
            ),
            ReconcileError::BadOutcome => write!(f, "the outcome must be done or not_applied"),
            ReconcileError::Evidence(e) => write!(f, "the reconciliation could not be recorded ({e}); nothing changed"),
            ReconcileError::Store(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for ReconcileError {}

impl From<rusqlite::Error> for ReconcileError {
    fn from(e: rusqlite::Error) -> Self {
        ReconcileError::Store(e.into())
    }
}

/// The operations table.
pub struct OperationStore {
    conn: Connection,
    path: PathBuf,
    /// The gate lock (`<db>.lock`, exclusive), held from [`Self::recover`]
    /// until [`Self::release_gate`] or drop.
    gate_lock: Option<File>,
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

const COLUMNS: &str = "operation_id, tool, call_digest, state, result, updated_at, result_masked";

/// Whether a stored result holds pseudonym tokens. A NULL flag is a row an
/// earlier version wrote: it masked every call, so any result it stored is
/// masked.
const MASKED: &str = "(result IS NOT NULL AND (result_masked IS NULL OR result_masked = 1))";

/// A raw table row: operation_id, tool, call_digest, state, result,
/// updated_at, result_masked.
type RawRow = (String, String, Vec<u8>, String, Option<String>, String, Option<bool>);

fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?))
}

fn to_row(raw: RawRow) -> Result<OperationRow, OperationsError> {
    let (operation_id, tool, digest, state, result, updated_at, masked) = raw;
    let call_digest: [u8; 32] = digest
        .try_into()
        .map_err(|_| OperationsError(format!("operation {operation_id}: call_digest is not 32 bytes")))?;
    // See MASKED: an earlier version's stored result is masked.
    let result_masked = result.is_some() && masked.unwrap_or(true);
    Ok(OperationRow { state: state.parse()?, operation_id, tool, call_digest, result, updated_at, result_masked })
}

impl OperationStore {
    /// Open (creating if needed) the operations database at `path`. Opening
    /// changes no row; a gate also calls [`Self::recover`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, OperationsError> {
        let path = path.as_ref().to_path_buf();
        // It holds masked results and the operation-id key: a new database is
        // owner-only on unix (SQLite gives its journal the same mode). An
        // existing file keeps the permissions the operator gave it.
        #[cfg(unix)]
        if !path.as_os_str().is_empty() && path != Path::new(":memory:") {
            use std::os::unix::fs::OpenOptionsExt;
            match OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path) {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(OperationsError(format!("cannot create {}: {e}", path.display()))),
            }
        }
        let conn = Connection::open(&path)?;
        // The gate and `cloakpipe operations` may use the database at once.
        conn.busy_timeout(Duration::from_secs(10))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS operations (
                operation_id TEXT PRIMARY KEY,
                tool TEXT,
                call_digest BLOB,
                state TEXT,
                result TEXT,
                updated_at TEXT,
                result_masked INTEGER
            );
            CREATE TABLE IF NOT EXISTS operation_id_key (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                key BLOB NOT NULL CHECK (length(key) = 32)
            );
            CREATE TABLE IF NOT EXISTS operation_origin (
                operation_id TEXT PRIMARY KEY,
                task_id TEXT,
                session TEXT
            );",
        )?;
        // A database an earlier version made has no `result_masked`: add it,
        // leaving it NULL on the existing rows (see MASKED).
        let has_flag: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('operations') WHERE name = 'result_masked'",
            [],
            |r| r.get(0),
        )?;
        if !has_flag {
            conn.execute_batch("ALTER TABLE operations ADD COLUMN result_masked INTEGER")?;
        }
        // Likewise the budget columns (NULL: the call had no budget).
        let has_budget: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM pragma_table_info('operations') WHERE name = 'budget_key'",
            [],
            |r| r.get(0),
        )?;
        if !has_budget {
            // All three or none: a crash between them would leave a database
            // this check takes for a current one.
            conn.execute_batch(
                "BEGIN;
                 ALTER TABLE operations ADD COLUMN budget_key TEXT;
                 ALTER TABLE operations ADD COLUMN amount INTEGER;
                 ALTER TABLE operations ADD COLUMN derived_id TEXT;
                 COMMIT;",
            )?;
        }
        conn.execute_batch("CREATE INDEX IF NOT EXISTS operations_derived ON operations (derived_id) WHERE derived_id IS NOT NULL")?;
        conn.execute_batch("CREATE INDEX IF NOT EXISTS operations_budget ON operations (budget_key) WHERE budget_key IS NOT NULL")?;
        // A new database's key comes from the OS CSPRNG; a key already
        // stored (including one an earlier version made) is kept.
        let mut key = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut key);
        conn.execute("INSERT OR IGNORE INTO operation_id_key (id, key) VALUES (1, ?1)", params![&key[..]])?;
        Ok(Self { conn, path, gate_lock: None })
    }

    /// The lock file a running gate holds: `<db>.lock` beside the database.
    pub fn gate_lock_path(&self) -> PathBuf {
        let mut name = self.path.file_name().map(|n| n.to_os_string()).unwrap_or_default();
        name.push(".lock");
        self.path.with_file_name(name)
    }

    /// Take the database for this gate: an exclusive advisory lock on
    /// [`Self::gate_lock_path`], held until [`Self::release_gate`] or drop
    /// (or the process exits). Fails if another gate holds it.
    fn claim_for_gate(&mut self) -> Result<(), OperationsError> {
        if self.gate_lock.is_some() {
            return Ok(());
        }
        let lock_path = self.gate_lock_path();
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let file = options
            .open(&lock_path)
            .map_err(|e| OperationsError(format!("cannot open gate lock {}: {e}", lock_path.display())))?;
        match file.try_lock() {
            Ok(()) => {
                self.gate_lock = Some(file);
                Ok(())
            }
            Err(TryLockError::WouldBlock) => Err(OperationsError(format!(
                "{} is in use by another gate (lock {} is held): one gate per operations database; \
                 stop the other mcp-proxy or give this one its own --operations-db",
                self.path.display(),
                lock_path.display()
            ))),
            Err(TryLockError::Error(e)) => {
                Err(OperationsError(format!("cannot lock {}: {e}", lock_path.display())))
            }
        }
    }

    /// Give the database up (the gate has stopped): another gate may start.
    pub fn release_gate(&mut self) {
        self.gate_lock = None;
    }

    /// This database's secret key for derived operation ids
    /// ([`cloakpipe_release::action::derive_operation_id`]): 32 bytes from
    /// the OS CSPRNG, made when the database is created. It never leaves the
    /// database, so a ledger holder cannot test argument guesses against a
    /// derived id.
    pub fn operation_id_key(&self) -> Result<[u8; 32], OperationsError> {
        let key: Vec<u8> = self.conn.query_row("SELECT key FROM operation_id_key WHERE id = 1", [], |r| r.get(0))?;
        key.try_into().map_err(|_| OperationsError("operation id key is not 32 bytes".into()))
    }

    /// Start-up sweep: take the database for this gate (an error if another
    /// gate holds it), then every operation a previous process left
    /// `in_flight` becomes `unknown` (its reply can no longer arrive).
    /// Returns their ids.
    pub fn recover(&mut self) -> Result<Vec<String>, OperationsError> {
        self.claim_for_gate()?;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let ids: Vec<String> = {
            let mut stmt = tx.prepare("SELECT operation_id FROM operations WHERE state = 'in_flight' ORDER BY operation_id")?;
            let ids = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
            ids
        };
        tx.execute("UPDATE operations SET state = 'unknown', updated_at = ?1 WHERE state = 'in_flight'", params![now()])?;
        tx.commit()?;
        Ok(ids)
    }

    /// Decide what to do with a call, and record a forwarded one as
    /// `in_flight`, in one `BEGIN IMMEDIATE` transaction.
    pub fn begin(&mut self, operation_id: &str, tool: &str, call_digest: &[u8; 32]) -> Result<Begin, OperationsError> {
        self.begin_for(operation_id, tool, call_digest, &Origin::default(), None, false)
    }

    /// What operations under `budget_key` other than `except` spent or still
    /// hold: the amounts of those `done`, `in_flight` or `unknown` (a failed
    /// or not-applied one holds nothing). An overflowing sum is an error.
    pub fn budget_spent(&self, budget_key: &str, except: &str) -> Result<i64, OperationsError> {
        Ok(self.conn.query_row(
            "SELECT COALESCE(SUM(amount), 0) FROM operations
             WHERE budget_key = ?1 AND operation_id != ?2 AND state IN ('in_flight', 'done', 'unknown')",
            params![budget_key, except],
            |r| r.get(0),
        )?)
    }

    /// The operation a budgeted call already is, if it ran or may have run:
    /// the row whose id or `derived_id` is `derived_id` and whose state is
    /// `done`, `in_flight` or `unknown`.
    pub fn known_as(&self, derived_id: &str) -> Result<Option<OperationRow>, OperationsError> {
        self.conn
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM operations
                     WHERE (operation_id = ?1 OR derived_id = ?1) AND state IN ('in_flight', 'done', 'unknown')
                     ORDER BY operation_id LIMIT 1"
                ),
                params![derived_id],
                row,
            )
            .optional()?
            .map(to_row)
            .transpose()
    }

    /// [`Self::begin`] for a call of `origin`'s, kept for [`Self::origin`],
    /// that draws `budget` (its key, its amount and its derived id): a
    /// forwarded call's row holds the amount until it settles. `known`: the
    /// call was let through only as an operation that already ran
    /// ([`Self::known_as`]), without its budget or approval being checked, so
    /// it is never forwarded ([`Begin::Released`]).
    pub fn begin_for(
        &mut self,
        operation_id: &str,
        tool: &str,
        call_digest: &[u8; 32],
        origin: &Origin,
        budget: Option<(&str, i64, &str)>,
        known: bool,
    ) -> Result<Begin, OperationsError> {
        let (budget_key, amount, derived_id) = (budget.map(|b| b.0), budget.map(|b| b.1), budget.map(|b| b.2));
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing = tx
            .query_row(&format!("SELECT {COLUMNS} FROM operations WHERE operation_id = ?1"), params![operation_id], row)
            .optional()?
            .map(to_row)
            .transpose()?;
        let decision = match existing {
            None if known => Begin::Released,
            Some(r) if known && r.call_digest == *call_digest && r.tool == tool && matches!(r.state, OperationState::Failed | OperationState::NotApplied) => {
                Begin::Released
            }
            None => {
                tx.execute(
                    "INSERT INTO operations (operation_id, tool, call_digest, state, result, updated_at, result_masked, budget_key, amount, derived_id)
                     VALUES (?1, ?2, ?3, 'in_flight', NULL, ?4, 0, ?5, ?6, ?7)",
                    params![operation_id, tool, &call_digest[..], now(), budget_key, amount, derived_id],
                )?;
                Begin::Forward
            }
            Some(r) if r.call_digest != *call_digest || r.tool != tool => Begin::Conflict,
            Some(r) => match r.state {
                OperationState::Done if !origin.may_replay(origin_of(&tx, operation_id)?.as_ref()) => Begin::Conflict,
                OperationState::Done => Begin::Replay { masked: r.result_masked, result: r.result },
                s @ (OperationState::InFlight | OperationState::Unknown) => Begin::ReconcileBeforeRetry(s),
                OperationState::Failed | OperationState::NotApplied => {
                    tx.execute(
                        "UPDATE operations SET state = 'in_flight', result = NULL, result_masked = 0, updated_at = ?2,
                             budget_key = ?3, amount = ?4, derived_id = ?5 WHERE operation_id = ?1",
                        params![operation_id, now(), budget_key, amount, derived_id],
                    )?;
                    Begin::Forward
                }
            },
        };
        if decision == Begin::Forward {
            tx.execute(
                "INSERT OR REPLACE INTO operation_origin (operation_id, task_id, session) VALUES (?1, ?2, ?3)",
                params![operation_id, origin.task_id, origin.session],
            )?;
        }
        tx.commit()?;
        Ok(decision)
    }

    /// Whose call last started the operation (nobody's, for one an earlier
    /// version started).
    pub fn origin(&self, operation_id: &str) -> Result<Origin, OperationsError> {
        Ok(origin_of(&self.conn, operation_id)?.unwrap_or_default())
    }

    /// Settle an `in_flight` operation as `done` (with its result, raw as
    /// the tool returned it), `failed` or `unknown`. Returns false when the
    /// operation is not `in_flight` (absent, or already settled or
    /// reconciled): nothing changes.
    pub fn settle(&mut self, operation_id: &str, state: OperationState, result: Option<&str>) -> Result<bool, OperationsError> {
        self.settle_with(operation_id, state, result, false)
    }

    /// [`Self::settle`] for a result stored under the PII transform: it holds
    /// pseudonym tokens, and replaying it needs the vault.
    pub fn settle_masked(&mut self, operation_id: &str, state: OperationState, result: Option<&str>) -> Result<bool, OperationsError> {
        self.settle_with(operation_id, state, result, true)
    }

    fn settle_with(&mut self, operation_id: &str, state: OperationState, result: Option<&str>, masked: bool) -> Result<bool, OperationsError> {
        if !matches!(state, OperationState::Done | OperationState::Failed | OperationState::Unknown) {
            return Err(OperationsError(format!("cannot settle an operation as {state}")));
        }
        let changed = self.conn.execute(
            "UPDATE operations SET state = ?2, result = ?3, result_masked = ?4, updated_at = ?5
             WHERE operation_id = ?1 AND state = 'in_flight'",
            params![operation_id, state.as_str(), result, masked && result.is_some(), now()],
        )?;
        Ok(changed == 1)
    }

    /// The `done` operations whose stored result holds pseudonym tokens (from
    /// the PII transform, or from an earlier version, which always masked),
    /// by operation id. A retry replays that result, so a gate without the
    /// vault must not run on this database.
    pub fn masked_results(&self) -> Result<Vec<String>, OperationsError> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT operation_id FROM operations WHERE state = 'done' AND {MASKED} ORDER BY operation_id"))?;
        let ids = stmt.query_map([], |r| r.get(0))?.collect::<rusqlite::Result<Vec<String>>>()?;
        Ok(ids)
    }

    pub fn get(&self, operation_id: &str) -> Result<Option<OperationRow>, OperationsError> {
        self.conn
            .query_row(&format!("SELECT {COLUMNS} FROM operations WHERE operation_id = ?1"), params![operation_id], row)
            .optional()?
            .map(to_row)
            .transpose()
    }

    /// Every operation (or those in `state`), by operation id.
    pub fn list(&self, state: Option<OperationState>) -> Result<Vec<OperationRow>, OperationsError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {COLUMNS} FROM operations WHERE ?1 IS NULL OR state = ?1 ORDER BY operation_id"
        ))?;
        let raw = stmt.query_map(params![state.map(|s| s.as_str())], row)?.collect::<rusqlite::Result<Vec<_>>>()?;
        raw.into_iter().map(to_row).collect()
    }

    /// An operator's verdict on an `unknown` (or, with `force`, `in_flight`) operation:
    /// `done` (it happened; a retry replays) or `not_applied` (it did not; a
    /// retry runs it). `evidence` records the reconciliation (the ledger hop)
    /// inside the transaction: if it fails, nothing changes.
    pub fn reconcile(
        &mut self,
        operation_id: &str,
        outcome: OperationState,
        force: bool,
        evidence: impl FnOnce() -> Result<(), String>,
    ) -> Result<(), ReconcileError> {
        if !matches!(outcome, OperationState::Done | OperationState::NotApplied) {
            return Err(ReconcileError::BadOutcome);
        }
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let state: Option<String> = tx
            .query_row("SELECT state FROM operations WHERE operation_id = ?1", params![operation_id], |r| r.get(0))
            .optional()?;
        let state: OperationState = state.ok_or(ReconcileError::NotFound)?.parse().map_err(ReconcileError::Store)?;
        if !matches!(state, OperationState::Unknown | OperationState::InFlight) {
            return Err(ReconcileError::NotPending(state));
        }
        if state == OperationState::InFlight && !force {
            return Err(ReconcileError::InFlight);
        }
        evidence().map_err(ReconcileError::Evidence)?;
        tx.execute(
            "UPDATE operations SET state = ?2, result = NULL, result_masked = 0, updated_at = ?3 WHERE operation_id = ?1",
            params![operation_id, outcome.as_str(), now()],
        )?;
        tx.commit()?;
        Ok(())
    }
}
