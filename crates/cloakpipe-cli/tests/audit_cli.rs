//! `cloakpipe audit` on a fake home: Claude Code and Codex sessions plus MCP
//! configs. The report counts MCP against built-in calls, finds secret files
//! and credentials without printing them, and `--captures` feeds `infer`.

use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Output};

fn bin(home: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cloakpipe"));
    c.env("HOME", home);
    c
}

const TOKEN: &str = "ghp_a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2a1B2";

fn tool_use(name: &str, input: Value) -> String {
    json!({ "type": "assistant", "timestamp": "2026-11-20T10:00:00Z",
            "message": { "content": [{ "type": "tool_use", "id": "t", "name": name, "input": input }] } })
    .to_string()
}

fn tool_result(text: &str) -> String {
    json!({ "type": "user", "message": { "content": [{ "type": "tool_result", "tool_use_id": "t", "content": text }] } }).to_string()
}

fn fake_home(home: &Path) {
    let project = home.join(".claude/projects/-repo");
    std::fs::create_dir_all(&project).unwrap();
    let mut lines = vec![
        "not json at all".to_string(),
        tool_use("Read", json!({ "file_path": "/repo/.env" })),
        tool_result(&format!("GITHUB_TOKEN={TOKEN}")),
        tool_use("Bash", json!({ "command": "git push --force origin main" })),
        tool_use("AskUserQuestion", json!({ "question": "should I read /repo/.env?" })),
    ];
    for i in 0..6 {
        lines.push(tool_use("mcp__github__create_issue", json!({ "repo": "acme/api", "title": format!("Bug {i}"), "labels": ["bug"] })));
    }
    std::fs::write(project.join("s1.jsonl"), lines.join("\n")).unwrap();

    let codex = home.join(".codex/sessions/2026/11/20");
    std::fs::create_dir_all(&codex).unwrap();
    let rec = |p: Value| json!({ "timestamp": "2026-11-21T09:00:00Z", "type": "response_item", "payload": p }).to_string();
    let codex_lines = [
        rec(json!({ "type": "function_call", "name": "create_issue", "namespace": "mcp__github",
                    "arguments": json!({ "repo": "acme/api", "title": "From codex", "labels": ["bug"] }).to_string() })),
        rec(json!({ "type": "custom_tool_call", "name": "exec", "input": "curl -X POST https://hooks.example/x" })),
    ];
    std::fs::write(codex.join("rollout-1.jsonl"), codex_lines.join("\n")).unwrap();

    std::fs::write(
        home.join(".claude.json"),
        json!({ "mcpServers": {
            "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": { "GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_inline" } },
            "linear": { "type": "http", "url": "https://mcp.linear.app/sse" } } })
        .to_string(),
    )
    .unwrap();
}

fn ok(out: &Output) -> String {
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(out.status.success(), "exit {:?}\n{stdout}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
    stdout
}

#[test]
fn report_counts_and_never_prints_values() {
    let home = tempfile::tempdir().unwrap();
    fake_home(home.path());

    let text = ok(&bin(home.path()).arg("audit").output().unwrap());
    assert!(!text.contains(TOKEN), "a credential value was printed:\n{text}");
    assert!(text.contains("Tool calls  11: MCP 7 (63.6%), built-in 4 (36.4%)"), "{text}");
    assert!(text.contains("claude-code 1, codex 1"), "{text}");

    let out = bin(home.path()).args(["audit", "--json"]).output().unwrap();
    let v: Value = serde_json::from_str(&ok(&out)).unwrap();
    assert_eq!(v["calls"], json!({ "total": 11, "mcp": 7, "builtin": 4 }));
    assert_eq!(v["mcp_servers"][0]["server"], "github");
    assert_eq!(v["mcp_servers"][0]["side_effect_calls"], 7);
    assert_eq!(v["mcp_servers"][0]["configured"], true);
    // The .env path in a question to the user is prose, not a file access.
    assert_eq!(v["secret_files"], json!({ ".env": { "Read": 1 } }));
    assert_eq!(v["shell_side_effects"], json!({ "git push": 1, "git push --force": 1, "http write": 1 }));
    assert_eq!(v["credentials"][0]["kind"], "github token");
    assert_eq!(v["credentials"][0]["sent_by_agent"], false);
    let linear = v["configured_servers"].as_array().unwrap().iter().find(|s| s["server"] == "linear").unwrap();
    assert_eq!(linear["called"], false);
    let github = v["configured_servers"].as_array().unwrap().iter().find(|s| s["server"] == "github").unwrap();
    assert_eq!(github["inline_credentials"], json!(["GITHUB_PERSONAL_ACCESS_TOKEN"]));
}

#[test]
fn captures_feed_infer_draft_and_backtest() {
    let home = tempfile::tempdir().unwrap();
    fake_home(home.path());
    let caps = home.path().join("caps");
    ok(&bin(home.path()).args(["audit", "--captures"]).arg(&caps).output().unwrap());
    let server = caps.join("github");
    assert_eq!(std::fs::read_dir(&server).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("capture-")).count(), 2);

    let draft = home.path().join("draft.yaml");
    ok(&bin(home.path()).arg("infer").arg(&server).arg("--out").arg(&draft).output().unwrap());
    let text = std::fs::read_to_string(&draft).unwrap();
    assert!(text.contains("create_issue"), "{text}");
    assert!(text.contains("7/7 captured calls pass"), "{text}");

    // Backtest: a contract without create_issue refuses all seven past calls.
    let narrow = home.path().join("narrow.yaml");
    std::fs::write(&narrow, "version: 1\nrelease: narrow\ntools:\n  list_issues:\n    args: {}\n").unwrap();
    let out = bin(home.path()).arg("infer").arg(&server).arg("--diff").arg(&narrow).output().unwrap();
    assert_eq!(out.status.code(), Some(1), "{}", String::from_utf8_lossy(&out.stdout));
    assert!(String::from_utf8_lossy(&out.stdout).contains("create_issue"));
}

#[test]
fn no_sessions_is_a_usage_error() {
    let home = tempfile::tempdir().unwrap();
    let out = bin(home.path()).arg("audit").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("no session files found"));
}
