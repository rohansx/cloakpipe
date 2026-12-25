//! The admin API (`mcp-proxy --admin-listen ADDR --admin-key-file FILE`):
//! opens, shows, changes and closes sessions (docs/SESSIONS.md).
//!
//! | | |
//! | --- | --- |
//! | `POST /admin/v1/sessions` | open one: `{"task": {"taskId": …}, "principal"?, "parent"?, "release"?, "ttl"?, "limits"?: {"max_steps"?}}`, answered `{"session", "token", …}` |
//! | `GET /admin/v1/sessions` | the live ones |
//! | `GET /admin/v1/sessions/<id>` | one |
//! | `PATCH /admin/v1/sessions/<id>` | `{"task": …}` replaces its task context |
//! | `DELETE /admin/v1/sessions/<id>` | close it and the ones opened under it |
//! | `GET /admin/v1/kill` | whether the gate is stopped ([`crate::stop`]) |
//! | `POST /admin/v1/kill` | `{"reason": …}` stops it: every call is refused as `emergency_stop` |
//! | `DELETE /admin/v1/kill` | `{"reason": …}` lets it run again |
//!
//! It is a listener of its own, so no path of the agents' listener reaches
//! it, and every request needs the admin key, which is not the listen token
//! (the CLI refuses to start with one key for both). It has its own
//! connections to the state database and the ledger: it never waits for a
//! decision. A session is opened or changed only if the ledger records it.
//! The token is in the answer to the opening and nowhere else, and task
//! context values are in no answer, log or ledger entry.

use crate::http::{check_bearer, check_origin, plain_json};
use crate::proxy::DecisionLog;
use crate::session::{NewSession, SessionError, SessionRow, SessionStore};
use crate::stop;
use anyhow::{Context, Result};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::Router;
use cloakpipe_ledger::decision::{DecisionDraft, Event, SessionInfo};
use cloakpipe_release::action::fingerprint;
use cloakpipe_release::v1::parse_duration;
use cloakpipe_release::ReleaseHash;
use serde::Deserialize;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// How long a session lasts when its opening does not say.
pub const DEFAULT_TTL: &str = "1h";

/// The longest reason a stop or a resume may carry.
const MAX_REASON: usize = 500;

/// The admin listener's address and key, and the gate's stop file
/// (`--stop-file`; without one `/admin/v1/kill` answers `503`).
#[derive(Clone)]
pub struct AdminConfig {
    pub addr: SocketAddr,
    pub key: String,
    pub stop_file: Option<PathBuf>,
}

/// What the admin API works on.
struct Admin {
    store: SessionStore,
    decisions: Option<DecisionLog>,
    /// The gate's release name and digest.
    release: String,
    digest: ReleaseHash,
}

struct Shared {
    key: String,
    stop_file: Option<PathBuf>,
    admin: Mutex<Admin>,
}

/// The bound admin listener.
pub struct AdminListener {
    listener: tokio::net::TcpListener,
    shared: Arc<Shared>,
}

impl AdminListener {
    /// Bind the listener. `release` is the gate's release name and digest,
    /// `decisions` the ledger openings and closings are recorded in.
    pub async fn bind(config: AdminConfig, store: SessionStore, decisions: Option<DecisionLog>, release: (String, ReleaseHash)) -> Result<Self> {
        anyhow::ensure!(!config.key.is_empty(), "the admin key is empty");
        let listener = tokio::net::TcpListener::bind(config.addr).await.with_context(|| format!("--admin-listen {}: cannot bind", config.addr))?;
        let local = listener.local_addr()?;
        if !local.ip().is_loopback() {
            eprintln!("warning: --admin-listen {local} is not a loopback address: whoever has the admin key can open sessions from there");
        }
        eprintln!("cloakpipe: admin API listening on http://{local}/admin/v1/sessions");
        let admin = Admin { store, decisions, release: release.0, digest: release.1 };
        Ok(Self { listener, shared: Arc::new(Shared { key: config.key, stop_file: config.stop_file, admin: Mutex::new(admin) }) })
    }

    /// Serve until the future is dropped.
    pub async fn serve(self) -> Result<()> {
        let app = Router::new()
            .route("/admin/v1/sessions", get(list).post(open))
            .route("/admin/v1/sessions/:id", get(show).patch(change).delete(close))
            .route("/admin/v1/kill", get(kill_status).post(kill).delete(resume))
            .with_state(self.shared);
        axum::serve(self.listener, app).await.context("serving the admin API")
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenRequest {
    task: Value,
    principal: Option<String>,
    parent: Option<String>,
    release: Option<String>,
    ttl: Option<String>,
    #[serde(default)]
    limits: Limits,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_steps: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangeRequest {
    task: Value,
}

type Answer = Result<(StatusCode, Value), SessionError>;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn rfc3339(unix: i64) -> Option<String> {
    chrono::DateTime::from_timestamp(unix, 0).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Result<T, SessionError> {
    serde_json::from_slice(body).map_err(|e| SessionError::Invalid(format!("the request body: {e}")))
}

/// A session as the API shows it: no context values, no token.
fn view(s: &SessionRow, now: i64) -> Value {
    let expired = !s.live_at(now) && s.reason.is_none();
    json!({
        "session": s.id,
        "release": s.release,
        "principal": s.principal,
        "parent": s.parent,
        "task_id": s.task_id(),
        "state": if expired { "expired" } else { s.state.as_str() },
        "reason": s.reason,
        "limits": { "max_steps": s.max_steps },
        "opened_at": rfc3339(s.opened_at),
        "expires_at": rfc3339(s.expires_at),
    })
}

/// Append a `session.*` entry: who, what for, how much, and a keyed hash of
/// the context (the call fingerprint of the context under a name no tool has).
fn record(log: &mut Option<DecisionLog>, own: (&str, ReleaseHash), s: &SessionRow, event: Event, reason: &str) -> Result<(), String> {
    let Some(log) = log else { return Ok(()) };
    let context = fingerprint(&own.1, "session.context", &s.task).0;
    let draft = DecisionDraft {
        // Another release's digest is not known here.
        release: (s.release == own.0).then(|| own.1.to_string()),
        task_id: Some(s.task_id().to_string()),
        session: Some(SessionInfo {
            id: s.id.clone(),
            principal: s.principal.clone(),
            parent: s.parent.clone(),
            max_steps: s.max_steps,
            expires_at: rfc3339(s.expires_at),
            context: Some(log.key().args_fingerprint(&context)),
        }),
        ..DecisionDraft::session(event, reason)
    };
    log.append(draft, None).map(|_| ()).map_err(|e| {
        tracing::warn!("decision ledger: session entry not recorded: {e:#}");
        "the decision ledger could not be written".to_string()
    })
}

impl Admin {
    fn open(&mut self, body: &[u8]) -> Answer {
        let req: OpenRequest = parse(body)?;
        let ttl = req.ttl.as_deref().unwrap_or(DEFAULT_TTL);
        let new = NewSession {
            release: req.release.unwrap_or_else(|| self.release.clone()),
            principal: req.principal,
            parent: req.parent,
            task: req.task,
            max_steps: req.limits.max_steps,
            ttl_secs: parse_duration(ttl).map_err(|e| SessionError::Invalid(format!("ttl: {e}")))?,
        };
        let (log, own, now) = (&mut self.decisions, (self.release.as_str(), self.digest), now());
        let (s, token) = self.store.create(new, now, |s| record(log, own, s, Event::SessionOpen, "session_opened"))?;
        let mut body = view(&s, now);
        body["token"] = Value::String(token);
        Ok((StatusCode::CREATED, body))
    }

    fn list(&self) -> Answer {
        let now = now();
        let sessions: Vec<Value> = self.store.list(now)?.iter().map(|s| view(s, now)).collect();
        Ok((StatusCode::OK, json!({ "sessions": sessions })))
    }

    fn show(&self, id: &str) -> Answer {
        let s = self.store.get(id)?.ok_or(SessionError::NotFound)?;
        Ok((StatusCode::OK, view(&s, now())))
    }

    fn change(&mut self, id: &str, body: &[u8]) -> Answer {
        let req: ChangeRequest = parse(body)?;
        let (log, own, now) = (&mut self.decisions, (self.release.as_str(), self.digest), now());
        let s = self.store.set_task(id, req.task, now, |s| record(log, own, s, Event::SessionUpdate, "session_updated"))?;
        Ok((StatusCode::OK, view(&s, now)))
    }

    fn close(&mut self, id: &str) -> Answer {
        // Closing is the safe direction: it holds even if unrecorded.
        let mut recorded = true;
        for s in &self.store.close(id)? {
            let reason = if s.id == id { "session_closed" } else { "parent_closed" };
            recorded &= record(&mut self.decisions, (&self.release, self.digest), s, Event::SessionClose, reason).is_ok();
        }
        Ok((StatusCode::OK, json!({ "session": id, "state": "closed", "recorded": recorded })))
    }
}

/// Check the key and the origin, then run `f` off the async threads.
async fn run(shared: Arc<Shared>, headers: HeaderMap, f: impl FnOnce(&mut Admin) -> Answer + Send + 'static) -> Response {
    if let Err(resp) = check_bearer(&headers, &shared.key).and_then(|_| check_origin(&headers)) {
        return *resp;
    }
    let answer = tokio::task::spawn_blocking(move || f(&mut shared.admin.lock().unwrap_or_else(|p| p.into_inner()))).await;
    let failed = |status: StatusCode, e: &SessionError| (status, json!({ "error": e.to_string() }));
    let (status, body) = match &answer {
        Ok(Ok(ok)) => ok.clone(),
        Ok(Err(e @ SessionError::Invalid(_))) => failed(StatusCode::BAD_REQUEST, e),
        Ok(Err(e @ SessionError::NotFound)) => failed(StatusCode::NOT_FOUND, e),
        Ok(Err(e @ SessionError::Conflict(_))) => failed(StatusCode::CONFLICT, e),
        Ok(Err(e @ SessionError::Store(_))) => failed(StatusCode::INTERNAL_SERVER_ERROR, e),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, json!({ "error": "internal error" })),
    };
    let mut resp = plain_json(status, body);
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn open(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    run(shared, headers, move |a| a.open(&body)).await
}

async fn list(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    run(shared, headers, |a| a.list()).await
}

async fn show(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    run(shared, headers, move |a| a.show(&id)).await
}

async fn change(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<String>, body: Bytes) -> Response {
    run(shared, headers, move |a| a.change(&id, &body)).await
}

async fn close(State(shared): State<Arc<Shared>>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    run(shared, headers, move |a| a.close(&id)).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reason {
    reason: String,
}

fn failed(status: StatusCode, why: &str) -> Response {
    plain_json(status, json!({ "error": why }))
}

/// Check the key and the origin, then stop (`Some(true)`), resume
/// (`Some(false)`) or only look, and answer how the gate stands. A stop or a
/// resume needs a reason. Touching a file is quick: no blocking thread.
fn stop_switch(shared: &Shared, headers: &HeaderMap, change: Option<(bool, &[u8])>) -> Response {
    if let Err(resp) = check_bearer(headers, &shared.key).and_then(|_| check_origin(headers)) {
        return *resp;
    }
    let Some(file) = &shared.stop_file else {
        return failed(StatusCode::SERVICE_UNAVAILABLE, "the gate was started without --stop-file");
    };
    if let Some((stopping, body)) = change {
        let reason = match serde_json::from_slice::<Reason>(body) {
            Ok(r) if !r.reason.trim().is_empty() && r.reason.chars().count() <= MAX_REASON => r.reason.trim().to_string(),
            _ => return failed(StatusCode::BAD_REQUEST, &format!("the request body: {{\"reason\": …}}, 1 to {MAX_REASON} characters")),
        };
        let changed = if stopping { stop::stop(file, &reason).map(|_| true) } else { stop::resume(file, &reason) };
        match changed {
            Ok(true) => tracing::warn!(reason = %reason, stopped = stopping, "the gate's stop switch was changed"),
            Ok(false) => return failed(StatusCode::CONFLICT, "the gate is not stopped"),
            Err(e) => {
                tracing::error!(error = %e, "the stop file could not be changed");
                return failed(StatusCode::INTERNAL_SERVER_ERROR, "the stop file could not be changed; see the gate's log");
            }
        }
    }
    plain_json(
        StatusCode::OK,
        match stop::status(file) {
            Some(held) => json!({ "stopped": true, "stopped_at": held.get("stopped_at"), "reason": held.get("reason") }),
            None => json!({ "stopped": false }),
        },
    )
}

async fn kill_status(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    stop_switch(&shared, &headers, None)
}

async fn kill(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    stop_switch(&shared, &headers, Some((true, &body)))
}

async fn resume(State(shared): State<Arc<Shared>>, headers: HeaderMap, body: Bytes) -> Response {
    stop_switch(&shared, &headers, Some((false, &body)))
}
