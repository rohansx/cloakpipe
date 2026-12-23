//! `cloakpipe hook`: the gate as a Claude Code `PreToolUse` hook, for the
//! built-in tools (Bash, Read, Edit, Write, WebFetch, ...) that never pass
//! through an MCP proxy.
//!
//! Claude Code runs the hook once per tool call with the call as JSON on
//! stdin (`tool_name`, `tool_input`). The same manifest, Cedar policy,
//! counters and signed decision ledger as `mcp-proxy` decide it. A refused
//! call is denied with the reason, which the model sees; an allowed call
//! prints nothing and goes on to Claude Code's own permission rules (the
//! hook never approves on the user's behalf). Any error, a panic included,
//! exits 2, which Claude Code treats as a block: the hook fails closed.
//! (Any other non-zero code would let the call through.)
//!
//! Parallel tool calls are parallel hook processes on one state database
//! and one ledger. A lock file beside the state database makes "check the
//! counters, then count this call" one step, so a budget is not overrun.

use crate::evidence::LedgerArgs;
use crate::keys::{usage, Res};
use crate::manifest::load_v1;
use clap::Args;
use cloakpipe_ledger::{Decision, DecisionDraft, Mode};
use cloakpipe_mcp::{GateMode, ToolGate};
use serde_json::{json, Value};
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long to wait for other hooks' counter checks. By default Claude Code
/// lets a call through when its hook times out, so this must end well before.
const LOCK_WAIT: Duration = Duration::from_secs(10);

/// Cedar refuses to evaluate with less than 100 KiB of stack left, and in a
/// static (musl) build the main thread looks that small, so every call was
/// refused. A thread has the stack it asks for.
const STACK: usize = 8 * 1024 * 1024;

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Manifest the built-in tools run under: tools are Claude Code's tool
    /// names (Bash, Read, Edit, Write, WebFetch, ...), closed by default
    #[arg(long)]
    pub manifest: PathBuf,
    /// enforce (default): deny calls that fail the gate; shadow: record what
    /// enforce would have decided and let every call through
    #[arg(long, value_parser = ["enforce", "shadow"], default_value = "enforce")]
    pub mode: String,
    /// Also gate `mcp__*` tools. Off by default: those go through
    /// `mcp-proxy`, and gating them twice would need them declared twice
    #[arg(long)]
    pub include_mcp: bool,
    /// State database for the Cedar policy's counters (default:
    /// $CLOAKPIPE_STATE_DB, else $CLOAKPIPE_HOME/state.db)
    #[arg(long)]
    pub state_db: Option<PathBuf>,
    #[command(flatten)]
    pub ledger: LedgerArgs,
}

pub fn run(a: HookArgs) -> i32 {
    // A panic message could quote an argument, and a panic's exit code (101)
    // would let the call through.
    std::panic::set_hook(Box::new(|_| eprintln!("error: internal error")));
    // A panic, or a thread that cannot start, is an error like any other.
    let done = std::thread::Builder::new().stack_size(STACK).spawn(move || run_inner(&a)).map(|t| t.join());
    match done {
        Ok(Ok(Ok(()))) => 0,
        // The error is already on stderr. Exit 2 blocks the call, and Claude
        // Code shows stderr to the model.
        _ => {
            eprintln!("cloakpipe hook: the call is blocked");
            2
        }
    }
}

fn run_inner(a: &HookArgs) -> Res<()> {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).map_err(|e| usage(format_args!("stdin: {e}")))?;
    let call: Value = serde_json::from_str(&input).map_err(|e| usage(format_args!("stdin is not a hook event: {e}")))?;
    let tool = call["tool_name"].as_str().ok_or_else(|| usage("hook event without tool_name"))?;
    if tool.starts_with("mcp__") && !a.include_mcp {
        return Ok(());
    }
    let args = call.get("tool_input").filter(|v| !v.is_null());
    let (gate, lock) = gate(a)?;
    // Read under the lock, so no call counted before this one is later than it.
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let verdict = gate.check(tool, args, &now);
    // Count every call that will run, for the policy's `<tool>_1h` counters.
    // Counted before the ledger entry, so a failed append still counts (fails safe).
    if verdict.is_ok() || a.mode == "shadow" {
        gate.record_forwarded(tool, &now).map_err(|d| usage(format_args!("call counters: {}", d.code())))?;
    }
    drop(lock);

    let release = gate.release().to_string();
    let draft = DecisionDraft {
        release: Some(release.clone()),
        // Only declared names: an undeclared one is chosen by the model.
        tool: Some(tool.to_string()).filter(|t| gate.declares(t)),
        policy_digest: gate.policy_digest(),
        mode: Some(if a.mode == "shadow" { Mode::Shadow } else { Mode::Enforce }),
        forwarded: verdict.is_ok() || a.mode == "shadow",
        ..DecisionDraft::call()
    };
    let draft = match &verdict {
        Ok(()) => draft,
        Err(d) => DecisionDraft { decision: Decision::Deny, reason: d.code(), path: d.path().map(str::to_string), ..draft },
    };
    if let Some(mut log) = a.ledger.decision_log("hook decisions")? {
        let fp = release.parse().ok().map(|r| cloakpipe_release::action::fingerprint(&r, tool, args.unwrap_or(&Value::Null)).0);
        log.append(draft, fp.as_ref()).map_err(|e| usage(format_args!("decision ledger: {e:#}")))?;
    }

    if let (Err(d), "enforce") = (&verdict, a.mode.as_str()) {
        let mut reason = format!("CloakPipe refused {tool}: {}", d.code());
        if let Some(p) = d.path() {
            reason.push_str(&format!(" at {p}"));
        }
        if let Some(ps) = d.policies().filter(|p| !p.is_empty()) {
            reason.push_str(&format!(" (policy {})", ps.join(", ")));
        }
        let out = json!({ "hookSpecificOutput": { "hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": reason } });
        let mut stdout = std::io::stdout();
        writeln!(stdout, "{out}").and_then(|()| stdout.flush()).map_err(|e| usage(format_args!("stdout: {e}")))?;
    }
    Ok(())
}

/// The gate and, when its policy reads counters, the lock that must be held
/// until the call is counted.
fn gate(a: &HookArgs) -> Res<(ToolGate, Option<File>)> {
    let manifest = load_v1(&a.manifest)?;
    // side_effect needs an operations store and a task context the hook has
    // not got: every such call would be refused. Say so instead.
    if let Some((tool, _)) = manifest.tools().iter().find(|(_, r)| r.side_effect) {
        return Err(usage(format_args!(
            "{}: {tool} has side_effect, which the hook cannot track (no outcome, no task context); remove it for hook manifests",
            a.manifest.display()
        )));
    }
    // Likewise limits: a hook process ends with its call.
    if !manifest.limits().is_empty() {
        return Err(usage(format_args!(
            "{}: loop and max_calls limit a session, which the hook has not got; remove them for hook manifests (Cedar counters work)",
            a.manifest.display()
        )));
    }
    let mode = if a.mode == "shadow" { GateMode::Shadow } else { GateMode::Enforce };
    let mut gate = ToolGate::from_manifest(mode, &manifest);
    let mut held = None;
    if gate.has_policy() {
        let path = crate::gate::state_db(a.state_db.as_ref())?;
        held = Some(lock(&path)?);
        let counters = cloakpipe_mcp::Counters::open(&path).map_err(|e| usage(format_args!("--state-db {}: {e}", path.display())))?;
        gate = gate.with_policy(counters).map_err(usage)?;
    }
    // No `ready()`: its only other check is the operations store, and
    // side_effect manifests are refused above.
    Ok((gate, held))
}

/// Take the lock file beside the state database, released when dropped.
fn lock(state_db: &Path) -> Res<File> {
    let mut path = state_db.as_os_str().to_owned();
    path.push(".lock");
    let fail = |e: &dyn std::fmt::Display| usage(format_args!("{}: {e}", Path::new(&path).display()));
    let file = File::options().create(true).append(true).open(&path).map_err(|e| fail(&e))?;
    let deadline = Instant::now() + LOCK_WAIT;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(e) => return Err(fail(&e)),
        }
    }
}
