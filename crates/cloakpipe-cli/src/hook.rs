//! `cloakpipe hook`: the gate as a Claude Code `PreToolUse` hook, for the
//! built-in tools (Bash, Read, Edit, Write, WebFetch, ...) that never pass
//! through an MCP proxy.
//!
//! Claude Code runs the hook once per tool call with the call as JSON on
//! stdin (`tool_name`, `tool_input`). The same manifest, Cedar policy,
//! counters and signed decision ledger as `mcp-proxy` decide it. A refused
//! call is denied with the reason, which the model sees; an allowed call
//! prints nothing and goes on to Claude Code's own permission rules (the
//! hook never approves on the user's behalf). Any error exits 2, which
//! Claude Code treats as a block: the hook fails closed.

use crate::evidence::{cloakpipe_home, LedgerArgs};
use crate::keys::{usage, Res};
use crate::manifest::load_v1;
use clap::Args;
use cloakpipe_ledger::{Decision, DecisionDraft, Mode};
use cloakpipe_mcp::{GateMode, ToolGate};
use serde_json::{json, Value};
use std::io::Read;
use std::path::PathBuf;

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
    match run_inner(&a) {
        Ok(()) => 0,
        // The error is already on stderr. Exit 2 blocks the call, and Claude
        // Code shows stderr to the model.
        Err(_) => {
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
    let gate = gate(a)?;
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let verdict = gate.check(tool, args, &now);
    // Count every call that will run, for the policy's `<tool>_1h` counters.
    // Counted before the ledger entry, so a failed append still counts (fails safe).
    if verdict.is_ok() || a.mode == "shadow" {
        gate.record_forwarded(tool, &now).map_err(|d| usage(format_args!("call counters: {}", d.code())))?;
    }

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
        println!("{out}");
    }
    Ok(())
}

fn gate(a: &HookArgs) -> Res<ToolGate> {
    let manifest = load_v1(&a.manifest)?;
    // side_effect needs an operations store and a task context the hook has
    // not got: every such call would be refused. Say so instead.
    if let Some((tool, _)) = manifest.tools().iter().find(|(_, r)| r.side_effect) {
        return Err(usage(format_args!(
            "{}: {tool} has side_effect, which the hook cannot track (no outcome, no task context); remove it for hook manifests",
            a.manifest.display()
        )));
    }
    let mode = if a.mode == "shadow" { GateMode::Shadow } else { GateMode::Enforce };
    let mut gate = ToolGate::from_manifest(mode, &manifest);
    if gate.has_policy() {
        let path = match a.state_db.clone().or_else(|| std::env::var_os("CLOAKPIPE_STATE_DB").filter(|v| !v.is_empty()).map(PathBuf::from)) {
            Some(p) => p,
            None => cloakpipe_home()?.join("state.db"),
        };
        let counters = cloakpipe_mcp::Counters::open(&path).map_err(|e| usage(format_args!("--state-db {}: {e}", path.display())))?;
        gate = gate.with_policy(counters).map_err(usage)?;
    }
    // No `ready()`: its only other check is the operations store, and
    // side_effect manifests are refused above.
    Ok(gate)
}
