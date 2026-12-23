//! `cloakpipe hook` as Claude Code runs it: one PreToolUse event on stdin,
//! a deny decision on stdout for a refused call, nothing for an allowed one,
//! exit 2 (a block) on any error, and every decision in the signed ledger.

use serde_json::{json, Value};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const MANIFEST: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/claude-code-hook/cloakpipe.manifest.yaml");

fn hook(home: &Path, extra: &[&str], event: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cloakpipe"))
        .args(["hook", "--manifest", MANIFEST])
        .args(extra)
        .env("CLOAKPIPE_HOME", home)
        .env_remove("CLOAKPIPE_LEDGER_DB")
        .env_remove("CLOAKPIPE_SIGNING_KEY")
        .env_remove("CLOAKPIPE_STATE_DB")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(event.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

fn event(tool: &str, input: Value) -> String {
    json!({ "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": input }).to_string()
}

fn denied(o: &Output) -> Option<String> {
    let v: Value = serde_json::from_slice(&o.stdout).ok()?;
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");
    v["hookSpecificOutput"]["permissionDecisionReason"].as_str().map(str::to_string)
}

#[test]
fn refuses_secrets_and_dangerous_shell_allows_normal_work() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    let allowed = [
        event("Read", json!({ "file_path": "/repo/src/main.rs" })),
        event("Bash", json!({ "command": "cargo test", "description": "run tests" })),
    ];
    for e in &allowed {
        let o = hook(h, &[], e);
        assert!(o.status.success() && o.stdout.is_empty(), "{e}: {o:?}");
    }
    let refused = [
        (event("Read", json!({ "file_path": "/repo/.env" })), "no-secret-files"),
        (event("Bash", json!({ "command": "git push origin main --force" })), "no-dangerous-shell"),
        (event("NotebookEdit", json!({ "notebook_path": "/x.ipynb" })), "undeclared_tool"),
        (event("WebFetch", json!({ "url": "http://plain.example", "prompt": "x" })), "argument_invalid"),
        (event("Read", json!({ "file_path": "/repo/a", "encoding": "x" })), "undeclared_argument"),
    ];
    for (e, why) in &refused {
        let o = hook(h, &[], e);
        assert!(o.status.success(), "{o:?}");
        let reason = denied(&o).unwrap_or_else(|| panic!("{e} was not denied"));
        assert!(reason.contains(why), "{reason}");
    }
    // MCP tools are left to mcp-proxy unless asked for.
    let mcp = event("mcp__github__delete_repo", json!({}));
    assert!(hook(h, &[], &mcp).stdout.is_empty());
    assert!(denied(&hook(h, &["--include-mcp"], &mcp)).unwrap().contains("undeclared_tool"));

    // Every decision is in the signed ledger, and the pack verifies.
    let pack = h.join("pack.tar");
    let bin = env!("CARGO_BIN_EXE_cloakpipe");
    let ok = |args: &[&str]| Command::new(bin).args(args).env("CLOAKPIPE_HOME", h).output().unwrap();
    assert!(ok(&["ledger", "export", "--out", pack.to_str().unwrap()]).status.success());
    let v = ok(&["verify", pack.to_str().unwrap()]);
    let text = String::from_utf8_lossy(&v.stdout);
    assert!(v.status.success() && text.contains("denials: 6"), "{text}");
}

#[test]
fn shadow_records_but_never_denies() {
    let home = tempfile::tempdir().unwrap();
    let o = hook(home.path(), &["--mode", "shadow"], &event("Read", json!({ "file_path": "/repo/.env" })));
    assert!(o.status.success() && o.stdout.is_empty(), "{o:?}");
}

#[test]
fn errors_block_the_call() {
    let home = tempfile::tempdir().unwrap();
    assert_eq!(hook(home.path(), &[], "not json").status.code(), Some(2));
    let o = Command::new(env!("CARGO_BIN_EXE_cloakpipe"))
        .args(["hook", "--manifest", "/nonexistent.yaml"])
        .env("CLOAKPIPE_HOME", home.path())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(o.status.code(), Some(2));
}

fn custom(dir: &Path, tools: &str, policy: &str) -> String {
    std::fs::write(dir.join("p.cedar"), policy).unwrap();
    let m = dir.join("m.yaml");
    std::fs::write(&m, format!("release: t\nversion: \"1\"\npolicy: ./p.cedar\ntools:\n{tools}")).unwrap();
    m.to_string_lossy().into_owned()
}

fn hook_with(home: &Path, manifest: &str, event: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cloakpipe"))
        .args(["hook", "--manifest", manifest])
        .env("CLOAKPIPE_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(event.as_bytes()).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn counters_persist_across_invocations() {
    let home = tempfile::tempdir().unwrap();
    let m = custom(
        home.path(),
        "  Bash:\n    args:\n      command: { type: string, required: true }\n",
        "permit (principal, action, resource);\n@id(\"budget\")\nforbid (principal, action == Action::\"Bash\", resource) when { context.counters.Bash_1h >= 2 };\n",
    );
    let e = event("Bash", json!({ "command": "ls" }));
    assert!(hook_with(home.path(), &m, &e).stdout.is_empty());
    assert!(hook_with(home.path(), &m, &e).stdout.is_empty());
    assert!(denied(&hook_with(home.path(), &m, &e)).unwrap().contains("budget"), "the third call is over budget");
}

#[test]
fn side_effect_manifests_are_refused_at_start() {
    let home = tempfile::tempdir().unwrap();
    let m = custom(home.path(), "  Write:\n    args:\n      file_path: { type: string }\n    side_effect: true\n", "permit (principal, action, resource);\n");
    let o = hook_with(home.path(), &m, &event("Write", json!({ "file_path": "/x" })));
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("side_effect"));
}
