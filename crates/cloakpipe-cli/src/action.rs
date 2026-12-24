//! `cloakpipe action fingerprint` and `cloakpipe approve`: signed approval
//! receipts for one exact tool call (docs/ACTION_BOUNDARY.md).
//!
//! Exit codes follow `release`: 0 ok, 1 invalid input (manifest, arguments,
//! task context, undeclared tool), 2 usage or I/O error.

use crate::keys::{invalid, now_arg, read, rfc3339, signing_key, usage, Res};
use crate::manifest::{kind, load_v1, Loaded};
use crate::release::{load_valid, EXIT_OK};
use clap::{Args, Subcommand};
use cloakpipe_mcp::quorum::receipt_name;
use cloakpipe_receipt::approval::{is_valid_operation_id, OPERATION_ID_FORBIDDEN, parse_json_strict, read_unverified, sign_approval, Approval};
use cloakpipe_receipt::dsse::parse_rfc3339;
use cloakpipe_release::action::{fingerprint, ToolCallFingerprint};
use cloakpipe_release::v1::ManifestKind;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

#[derive(Subcommand)]
pub enum ActionCommands {
    /// Print the fingerprint of a tool call: what an approval receipt is about
    Fingerprint(FingerprintArgs),
}

#[derive(Args)]
pub struct FingerprintArgs {
    /// Manifest the call runs under (cloakpipe.manifest.yaml, or a legacy
    /// certifiable Agent Release)
    #[arg(long)]
    pub manifest: PathBuf,
    /// Tool name, as in tools/call
    #[arg(long)]
    pub tool: String,
    /// JSON file holding the call's arguments exactly as the agent will send them
    #[arg(long = "args", value_name = "FILE")]
    pub arguments: PathBuf,
}

#[derive(Args)]
pub struct ApproveArgs {
    /// Manifest the call runs under (cloakpipe.manifest.yaml, or a legacy
    /// certifiable Agent Release)
    #[arg(long)]
    pub manifest: PathBuf,
    /// Tool name, as in tools/call (must be declared by the manifest)
    #[arg(long)]
    pub tool: String,
    /// JSON file holding the call's arguments exactly as the agent will send them
    #[arg(long = "args", value_name = "FILE")]
    pub arguments: PathBuf,
    /// The trusted task context the gate will run with (its taskId is signed)
    #[arg(long = "task-context", value_name = "FILE")]
    pub task_context: PathBuf,
    /// Approver signing key (from `cloakpipe release keygen`)
    #[arg(long)]
    pub key: PathBuf,
    /// How long the approval stays valid: <n>s, <n>m, <n>h or <n>d
    #[arg(long, default_value = "15m")]
    pub expires: String,
    /// Operation id the call performs (default: a fresh UUID v4; for a call
    /// that needs several approvers, the id of the unfinished round in --out).
    /// Every approver of one call must sign the same one
    #[arg(long = "operation-id")]
    pub operation_id: Option<String>,
    /// Approval time, RFC 3339 (default: now)
    #[arg(long)]
    pub now: Option<String>,
    /// Directory to write <fingerprint hex>.approval.json into (created if
    /// missing); one file per approver when the call needs several
    #[arg(long)]
    pub out: PathBuf,
}

pub fn run(cmd: ActionCommands) -> i32 {
    match cmd {
        ActionCommands::Fingerprint(a) => crate::keys::finish(fingerprint_cmd(&a)),
    }
}

pub fn approve(a: ApproveArgs) -> i32 {
    crate::keys::finish(approve_inner(&a))
}

/// The manifest and the fingerprint of the call `tool(arguments file)`. A
/// legacy Agent Release must be certifiable, as before.
fn call(manifest: &Path, tool: &str, arguments: &Path) -> Res<(Loaded, ToolCallFingerprint, Value)> {
    let m = match kind(manifest)? {
        ManifestKind::V1 => Loaded::V1(Box::new(load_v1(manifest)?)),
        ManifestKind::Legacy => Loaded::Legacy(Box::new(load_valid(manifest)?)),
    };
    let src = read(arguments)?;
    let arguments: Value =
        parse_json_strict(&src).map_err(|e| invalid(format_args!("--args {}: not JSON: {e}", arguments.display())))?;
    let fp = fingerprint(&m.digest(), tool, &arguments);
    Ok((m, fp, arguments))
}

fn fingerprint_cmd(a: &FingerprintArgs) -> Res<i32> {
    let (_, fp, _) = call(&a.manifest, &a.tool, &a.arguments)?;
    println!("{fp}");
    Ok(EXIT_OK)
}

/// `<n>s|m|h|d`, positive.
fn duration(s: &str) -> Option<chrono::Duration> {
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: i64 = n.parse().ok().filter(|n| *n > 0)?;
    match unit {
        "s" => chrono::Duration::try_seconds(n),
        "m" => chrono::Duration::try_minutes(n),
        "h" => chrono::Duration::try_hours(n),
        "d" => chrono::Duration::try_days(n),
        _ => None,
    }
}

fn approve_inner(a: &ApproveArgs) -> Res<i32> {
    let expires = duration(&a.expires)
        .ok_or_else(|| usage(format_args!("--expires {:?}: expected a positive <n>s, <n>m, <n>h or <n>d", a.expires)))?;
    let operation_id = match &a.operation_id {
        Some(id) if is_valid_operation_id(id) => Some(id.clone()),
        Some(id) => {
            return Err(usage(format_args!(
                "--operation-id {id:?}: expected 1-128 ASCII letters, digits, '-', '_', '.' or ':', \
                 without the evidence ledger's PII markers ({})",
                OPERATION_ID_FORBIDDEN.join(", ")
            )))
        }
        None => None,
    };
    let now = now_arg(a.now.as_deref())?;
    let not_after = now.checked_add_signed(expires).ok_or_else(|| usage("--expires: out of range"))?;
    let (key, keyid) = signing_key(&a.key)?;
    let (m, fp, arguments) = call(&a.manifest, &a.tool, &a.arguments)?;
    if !m.declares(&a.tool) {
        return Err(invalid(format_args!("tool {:?} is not declared by the manifest", a.tool)));
    }
    let task_src = read(&a.task_context)?;
    let task = parse_json_strict(&task_src)
        .map_err(|e| invalid(format_args!("task context {}: not JSON: {e}", a.task_context.display())))?;
    let Some(task_id) = task.get("taskId").and_then(Value::as_str) else {
        return Err(invalid(format_args!("task context {}: needs a string taskId", a.task_context.display())));
    };

    let quorum = match &m {
        Loaded::V1(m) => m.rule(&a.tool).and_then(|r| r.quorum(Some(&arguments))),
        Loaded::Legacy(_) => None,
    };
    if quorum.is_some_and(|q| !q.keys.is_empty() && !q.keys.contains(&keyid)) {
        return Err(invalid(format_args!("{keyid} may not approve this call: the manifest's approval.approvers does not list it")));
    }
    let required = quorum.map_or(1, |q| q.count);
    // The receipts of one approval name one operation: join what is there.
    let joined = || if required > 1 { pending_operation(&a.out, &fp, &m.digest().to_string(), task_id, now, required) } else { None };
    let operation_id = operation_id.or_else(joined).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());

    let approval = Approval {
        release: m.digest().to_string(),
        tool: a.tool.clone(),
        task_id: task_id.to_string(),
        operation_id,
        approver: keyid.clone(),
        approved_at: rfc3339(now),
        not_after: rfc3339(not_after),
    };
    let envelope = sign_approval(&fp, &approval, &key, &keyid);
    let bytes = format!("{}\n", serde_json::to_string_pretty(&envelope).expect("serialisable"));
    std::fs::create_dir_all(&a.out).map_err(|e| usage(format_args!("cannot create {}: {e}", a.out.display())))?;
    let name = if required > 1 { receipt_name(&fp.hex(), &key.verifying_key().to_bytes()) } else { format!("{}.approval.json", fp.hex()) };
    let path = a.out.join(name);
    write_atomic(&path, bytes.as_bytes()).map_err(|e| usage(format_args!("cannot write {}: {e}", path.display())))?;

    let mut report = json!({
        "receipt": path.to_string_lossy(),
        "fingerprint": fp.to_string(),
        "digest": format!("sha256:{}", hex::encode(Sha256::digest(bytes.as_bytes()))),
        "operationId": approval.operation_id,
        "approver": approval.approver,
        "notAfter": approval.not_after,
    });
    if required > 1 {
        report["required"] = json!(required);
    }
    println!("{}", serde_json::to_string_pretty(&report).expect("serialisable"));
    Ok(EXIT_OK)
}

/// The operation the next approver joins: that of the latest round of
/// receipts in `out` for this call, while the round is open. A round with an
/// expired receipt is over, and so is one that `required` approvers have
/// signed: its call may have run, and one new signature must not run it again
/// on receipts left from it. Nor is an older round than the latest joined.
///
/// Only the files in `out` tell: a receipt that was deleted, or is somewhere
/// else, is not seen. The signatures are the gate's to check; nothing read
/// here is trusted.
fn pending_operation(
    out: &Path,
    fp: &ToolCallFingerprint,
    release: &str,
    task_id: &str,
    now: chrono::DateTime<chrono::Utc>,
    required: usize,
) -> Option<String> {
    let hex = fp.hex();
    let files = std::fs::read_dir(out).ok()?.flatten().map(|e| e.path());
    let ours = files.filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&hex) && n.ends_with(".approval.json")));
    let receipts: Vec<_> = ours
        .filter_map(|p| read_unverified(&serde_json::from_slice(&std::fs::read(p).ok()?).ok()?))
        .filter(|(call, a)| *call == hex && a.release == release && a.task_id == task_id)
        .filter_map(|(_, a)| Some((parse_rfc3339(&a.approved_at)?, a)))
        .collect();
    let latest = receipts.iter().max_by_key(|(at, a)| (*at, &a.operation_id)).map(|(_, a)| a.operation_id.clone())?;
    let round: Vec<_> = receipts.iter().map(|(_, a)| a).filter(|a| a.operation_id == latest).collect();
    let unexpired = round.iter().all(|a| parse_rfc3339(&a.not_after).is_some_and(|t| t > now));
    let signers: std::collections::BTreeSet<&str> = round.iter().map(|a| a.approver.as_str()).collect();
    (unexpired && signers.len() < required && is_valid_operation_id(&latest)).then_some(latest)
}

/// Write via a temporary file and rename, so a gate never reads a partial receipt.
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}
