//! The stop file: an operator's off switch for a gate.
//!
//! While the file given to [`crate::ToolGate::with_stop_file`] exists, the
//! gate refuses every `tools/call` as `emergency_stop`, in shadow mode too.
//! The gate looks on each call, so stopping takes effect at once, needs no
//! running API (`touch` and `rm` work), and outlives a restart.
//!
//! [`stop`] and [`resume`] (the admin API's `/admin/v1/kill`) also append a
//! line to `<stop file>.log`: when, which, and the reason given.
// ponytail: a plain local log, not signed ledger entries. Each refused call
// is in the ledger as `emergency_stop`; add a ledger event kind if the
// stop and resume themselves must be tamper-evident.

use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// `<stop file>.log`.
pub fn log_path(stop_file: &Path) -> PathBuf {
    let mut name = stop_file.file_name().map(|n| n.to_os_string()).unwrap_or_default();
    name.push(".log");
    stop_file.with_file_name(name)
}

fn log(stop_file: &Path, action: &str, reason: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(log_path(stop_file))?;
    writeln!(f, "{}", json!({ "at": now(), "action": action, "reason": reason }))
}

/// Stop the gate: create the stop file, holding the reason and the time. An
/// existing stop keeps its own.
pub fn stop(stop_file: &Path, reason: &str) -> std::io::Result<()> {
    let body = json!({ "stopped_at": now(), "reason": reason });
    match std::fs::OpenOptions::new().write(true).create_new(true).open(stop_file) {
        Ok(mut f) => writeln!(f, "{body}")?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    log(stop_file, "stop", reason)
}

/// Let the gate run again: the reason is logged first, then the stop file
/// is removed. `false`: it was not stopped.
pub fn resume(stop_file: &Path, reason: &str) -> std::io::Result<bool> {
    if !stop_file.try_exists()? {
        return Ok(false);
    }
    log(stop_file, "resume", reason)?;
    std::fs::remove_file(stop_file)?;
    Ok(true)
}

/// What the stop file holds, when the gate is stopped: `stopped_at` and
/// `reason`, or an empty object for a file made by hand.
pub fn status(stop_file: &Path) -> Option<Value> {
    if !stop_file.try_exists().unwrap_or(true) {
        return None;
    }
    let held = std::fs::read_to_string(stop_file).ok().and_then(|s| serde_json::from_str::<Value>(&s).ok());
    Some(held.filter(Value::is_object).unwrap_or_else(|| json!({})))
}
