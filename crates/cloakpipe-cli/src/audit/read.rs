//! Reading local agent session files into tool calls.
//!
//! Formats (neither is a stable interface; both were checked against real
//! files in November 2026):
//!
//! - **Claude Code**: `~/.claude/projects/<project>/<session>.jsonl`, plus
//!   subagent transcripts below it. An `assistant` record's `message.content`
//!   holds `tool_use` blocks (`name`, `input`); a `user` record holds the
//!   matching `tool_result` blocks. MCP tools are named `mcp__<server>__<tool>`.
//! - **Codex**: `~/.codex/sessions/YYYY/MM/DD/rollout-*.jsonl`. A
//!   `response_item` record's `payload` is a `function_call` (`name`,
//!   `arguments` as a JSON string, MCP tools carry `namespace: mcp__<server>`)
//!   or a `custom_tool_call` (`name`, raw `input`); `*_output` payloads carry
//!   the results.

use chrono::{DateTime, Utc};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Agent {
    ClaudeCode,
    Codex,
}

impl Agent {
    pub fn name(self) -> &'static str {
        match self {
            Agent::ClaudeCode => "claude-code",
            Agent::Codex => "codex",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolCall {
    /// The full tool name as the agent saw it (`Bash`, `mcp__github__create_issue`).
    pub tool: String,
    pub args: Option<Value>,
}

impl ToolCall {
    /// `(server, tool)` for an MCP call.
    pub fn mcp(&self) -> Option<(&str, &str)> {
        let mut parts = self.tool.splitn(3, "__");
        match (parts.next(), parts.next(), parts.next()) {
            (Some("mcp"), Some(server), Some(tool)) if !server.is_empty() && !tool.is_empty() => Some((server, tool)),
            _ => None,
        }
    }
}

/// One session file.
#[derive(Debug, Clone)]
pub struct Session {
    pub agent: Agent,
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
    pub calls: Vec<ToolCall>,
    /// Every string the tools returned, for the secret scan.
    pub results: Vec<String>,
}

/// Every `*.jsonl` below `root` modified at or after `since`, sorted.
pub fn session_files(root: &Path, since: Option<SystemTime>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for e in entries.flatten() {
            let p = e.path();
            // ponytail: symlinks are not followed, so a link loop cannot hang the walk.
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() && p.extension().is_some_and(|x| x == "jsonl") {
                let fresh = since.is_none_or(|s| e.metadata().and_then(|m| m.modified()).is_ok_and(|m| m >= s));
                if fresh {
                    out.push(p);
                }
            }
        }
    }
    out.sort();
    out
}

/// Read one session file. Lines that are not JSON, or records of a kind not
/// listed above, are skipped: these files are written by other programs and
/// change between versions.
pub fn read(path: &Path, agent: Agent) -> std::io::Result<Session> {
    let text = std::fs::read_to_string(path)?;
    let mut s = Session { agent, first: None, last: None, calls: Vec::new(), results: Vec::new() };
    for line in text.lines() {
        let Ok(rec) = serde_json::from_str::<Value>(line) else { continue };
        if let Some(ts) = rec.get("timestamp").and_then(Value::as_str).and_then(|t| DateTime::parse_from_rfc3339(t).ok()) {
            let ts = ts.with_timezone(&Utc);
            s.first = Some(s.first.map_or(ts, |f| f.min(ts)));
            s.last = Some(s.last.map_or(ts, |l| l.max(ts)));
        }
        match agent {
            Agent::ClaudeCode => claude_record(&rec, &mut s),
            Agent::Codex => codex_record(&rec, &mut s),
        }
    }
    Ok(s)
}

fn claude_record(rec: &Value, s: &mut Session) {
    let Some(blocks) = rec.pointer("/message/content").and_then(Value::as_array) else { return };
    for b in blocks {
        match (rec.get("type").and_then(Value::as_str), b.get("type").and_then(Value::as_str)) {
            (Some("assistant"), Some("tool_use")) => {
                if let Some(name) = b.get("name").and_then(Value::as_str) {
                    s.calls.push(ToolCall { tool: name.to_string(), args: b.get("input").cloned() });
                }
            }
            (Some("user"), Some("tool_result")) => strings(b.get("content").unwrap_or(&Value::Null), &mut s.results),
            _ => {}
        }
    }
}

fn codex_record(rec: &Value, s: &mut Session) {
    let Some(p) = rec.get("payload").filter(|_| rec.get("type").and_then(Value::as_str) == Some("response_item")) else {
        return;
    };
    let name = p.get("name").and_then(Value::as_str).unwrap_or_default();
    match p.get("type").and_then(Value::as_str) {
        Some("function_call") if !name.is_empty() => {
            let tool = match p.get("namespace").and_then(Value::as_str) {
                Some(ns) if ns.starts_with("mcp__") => format!("{ns}__{name}"),
                _ => name.to_string(),
            };
            let raw = p.get("arguments").and_then(Value::as_str).unwrap_or_default();
            let args = serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()));
            s.calls.push(ToolCall { tool, args: Some(args) });
        }
        Some("custom_tool_call") if !name.is_empty() => {
            let input = p.get("input").cloned().unwrap_or(Value::Null);
            s.calls.push(ToolCall { tool: name.to_string(), args: Some(input) });
        }
        Some(t) if t.ends_with("_output") => strings(p.get("output").unwrap_or(&Value::Null), &mut s.results),
        _ => {}
    }
}

/// Every string leaf of `v`.
pub fn strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(x) => out.push(x.clone()),
        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
        Value::Object(o) => o.values().for_each(|x| strings(x, out)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_names_split_on_the_first_two_separators() {
        let c = |t: &str| ToolCall { tool: t.into(), args: None };
        assert_eq!(c("mcp__github__create_issue").mcp(), Some(("github", "create_issue")));
        assert_eq!(c("mcp__claude_ai_Docs__batch").mcp(), Some(("claude_ai_Docs", "batch")));
        assert_eq!(c("mcp__aws-mcp__aws___run_script").mcp(), Some(("aws-mcp", "aws___run_script")));
        assert_eq!(c("Bash").mcp(), None);
        assert_eq!(c("mcp__half").mcp(), None);
    }
}
