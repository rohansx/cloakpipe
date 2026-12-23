//! `cloakpipe audit`: what your coding agents already did, from the session
//! files they leave on disk. Nothing leaves the machine and no value is
//! printed: secrets appear as fingerprints, arguments as counts.
//!
//! ```text
//! cloakpipe audit                                  # report
//! cloakpipe audit --captures ./captures/           # also export MCP calls
//! cloakpipe infer ./captures/github/ --out github.manifest.draft.yaml
//! cloakpipe infer ./captures/github/ --diff github.manifest.yaml   # backtest
//! ```
//!
//! The export writes the MCP calls in `mcp-proxy --capture`'s format, one
//! directory per server, so `infer` drafts from history and `infer --diff`
//! replays history against a contract without new code paths.

mod read;
pub(crate) mod scan;

use crate::keys::{usage, Res};
use crate::release::EXIT_OK;
use clap::Args;
use cloakpipe_mcp::capture::Capture;
use read::{Agent, Session};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

#[derive(Debug, Args)]
pub struct AuditArgs {
    /// Claude Code sessions (default: ~/.claude/projects)
    #[arg(long, value_name = "DIR")]
    pub claude_dir: Option<PathBuf>,
    /// Codex sessions (default: ~/.codex/sessions)
    #[arg(long, value_name = "DIR")]
    pub codex_dir: Option<PathBuf>,
    /// Only sessions modified in the last N days
    #[arg(long, value_name = "DAYS")]
    pub since: Option<u64>,
    /// Print the report as JSON
    #[arg(long)]
    pub json: bool,
    /// Rows per table
    #[arg(long, default_value_t = 10)]
    pub top: usize,
    /// Also write every tool call in capture format, one directory per MCP
    /// server plus one for each agent's built-in tools, for `cloakpipe infer`
    /// (draft) and `infer --diff` (backtest)
    #[arg(long, value_name = "DIR")]
    pub captures: Option<PathBuf>,
    /// With --captures: store each string as its shape only (see `mcp-proxy --capture-shapes`)
    #[arg(long, requires = "captures")]
    pub capture_shapes: bool,
}

pub fn run(a: AuditArgs) -> i32 {
    crate::keys::finish(run_inner(&a))
}

fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default()
}

fn run_inner(a: &AuditArgs) -> Res<i32> {
    let home = home();
    // Further back than the clock can go means everything.
    let since = a.since.and_then(|d| SystemTime::now().checked_sub(Duration::from_secs(d.saturating_mul(86_400))));
    let roots = [
        (Agent::ClaudeCode, a.claude_dir.clone().unwrap_or_else(|| home.join(".claude/projects"))),
        (Agent::Codex, a.codex_dir.clone().unwrap_or_else(|| home.join(".codex/sessions"))),
    ];
    let mut sessions = Vec::new();
    for (agent, root) in &roots {
        for f in read::session_files(root, since) {
            match read::read(&f, *agent) {
                Ok(s) => sessions.push(s),
                Err(e) => eprintln!("audit: skipped {}: {e}", f.display()),
            }
        }
    }
    if sessions.is_empty() {
        let dirs: Vec<String> = roots.iter().map(|(_, r)| r.display().to_string()).collect();
        return Err(usage(format_args!("no session files found under {}", dirs.join(" or "))));
    }
    let report = Report::build(&sessions, scan::configured_servers(&home));
    if a.json {
        println!("{}", serde_json::to_string_pretty(&report.to_json()).unwrap_or_default());
    } else {
        print!("{}", report.to_text(a.top));
    }
    if let Some(dir) = &a.captures {
        let (files, calls) = export(&sessions, dir, a.capture_shapes).map_err(|e| usage(format_args!("--captures {}: {e}", dir.display())))?;
        eprintln!("wrote {calls} tool call(s), arguments included, to {files} capture file(s) under {} (owner-only; delete after use)", dir.display());
    }
    Ok(EXIT_OK)
}

/// Write each session's calls as capture files, `<dir>/<server>/capture-*.jsonl`.
/// Returns `(files, calls)`.
fn export(sessions: &[Session], dir: &Path, shapes: bool) -> std::io::Result<(usize, usize)> {
    let (mut files, mut calls) = (0, 0);
    for s in sessions {
        let mut by_server: BTreeMap<&str, Vec<(&str, Option<&Value>)>> = BTreeMap::new();
        // Built-in calls go to `<agent>-builtin`, the input for a `cloakpipe hook` manifest.
        let builtin = match s.agent {
            Agent::ClaudeCode => "claude-code-builtin",
            Agent::Codex => "codex-builtin",
        };
        for c in &s.calls {
            let (server, tool) = c.mcp().unwrap_or((builtin, c.tool.as_str()));
            by_server.entry(server).or_default().push((tool, c.args.as_ref()));
        }
        for (server, list) in by_server {
            // Coding agents have no trusted task context, so none is recorded.
            let cap = Capture::open(&dir.join(safe_name(server)), None, shapes)?;
            for (tool, args) in &list {
                cap.call(tool, *args);
            }
            files += 1;
            calls += list.len();
        }
    }
    Ok((files, calls))
}

fn safe_name(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_alphanumeric() || "-_.".contains(c) { c } else { '_' }).collect::<String>().trim_start_matches('.').to_string()
}

#[derive(Default)]
struct ServerStat {
    calls: usize,
    side_effect: usize,
    sessions: usize,
    tools: BTreeMap<String, usize>,
}

struct Leak {
    kind: &'static str,
    sessions: BTreeSet<usize>,
    in_args: bool,
}

struct Report {
    agents: BTreeMap<&'static str, usize>,
    span: (Option<String>, Option<String>),
    calls: usize,
    mcp: usize,
    servers: BTreeMap<String, ServerStat>,
    builtin: BTreeMap<String, usize>,
    shell: BTreeMap<&'static str, usize>,
    secret_files: BTreeMap<&'static str, BTreeMap<String, usize>>,
    leaks: BTreeMap<String, Leak>,
    configured: Vec<scan::Server>,
}

impl Report {
    fn build(sessions: &[Session], configured: Vec<scan::Server>) -> Self {
        let mut r = Report {
            agents: BTreeMap::new(),
            span: (None, None),
            calls: 0,
            mcp: 0,
            servers: BTreeMap::new(),
            builtin: BTreeMap::new(),
            shell: BTreeMap::new(),
            secret_files: BTreeMap::new(),
            leaks: BTreeMap::new(),
            configured,
        };
        let first = sessions.iter().filter_map(|s| s.first).min();
        let last = sessions.iter().filter_map(|s| s.last).max();
        r.span = (first.map(|t| t.format("%Y-%m-%d").to_string()), last.map(|t| t.format("%Y-%m-%d").to_string()));
        for (i, s) in sessions.iter().enumerate() {
            *r.agents.entry(s.agent.name()).or_default() += 1;
            let mut seen_servers = BTreeSet::new();
            for c in &s.calls {
                r.calls += 1;
                if let Some((server, tool)) = c.mcp() {
                    r.mcp += 1;
                    let st = r.servers.entry(server.to_string()).or_default();
                    st.calls += 1;
                    *st.tools.entry(tool.to_string()).or_default() += 1;
                    let lname = tool.to_ascii_lowercase();
                    if crate::infer::draft::SIDE_EFFECT_TOOL.iter().any(|v| lname.contains(v)) {
                        st.side_effect += 1;
                    }
                    if seen_servers.insert(server) {
                        st.sessions += 1;
                    }
                } else {
                    *r.builtin.entry(c.tool.clone()).or_default() += 1;
                    for e in scan::shell_effects(&c.tool, c.args.as_ref()) {
                        *r.shell.entry(e).or_default() += 1;
                    }
                }
                if let Some(args) = &c.args {
                    let labels = if scan::touches_files(&c.tool) { scan::secret_files(args) } else { Vec::new() };
                    for label in labels {
                        *r.secret_files.entry(label).or_default().entry(c.tool.clone()).or_default() += 1;
                    }
                    let mut texts = Vec::new();
                    read::strings(args, &mut texts);
                    for t in &texts {
                        r.leak(t, i, true);
                    }
                }
            }
            for t in &s.results {
                r.leak(t, i, false);
            }
        }
        r
    }

    fn leak(&mut self, text: &str, session: usize, in_args: bool) {
        for (kind, fp) in scan::secrets(text) {
            let l = self.leaks.entry(fp).or_insert_with(|| Leak { kind, sessions: BTreeSet::new(), in_args: false });
            l.sessions.insert(session);
            l.in_args |= in_args;
        }
    }

    fn sessions(&self) -> usize {
        self.agents.values().sum()
    }

    fn pct(&self, n: usize) -> String {
        if self.calls == 0 {
            return "0%".into();
        }
        format!("{:.1}%", n as f64 * 100.0 / self.calls as f64)
    }

    fn configured_names(&self) -> BTreeSet<&str> {
        self.configured.iter().map(|s| s.name.as_str()).collect()
    }

    fn to_text(&self, top: usize) -> String {
        let mut o = String::new();
        let line = |o: &mut String, s: String| {
            o.push_str(&s);
            o.push('\n');
        };
        line(&mut o, "CloakPipe audit: local agent sessions (read locally; values are never printed)".into());
        line(&mut o, String::new());
        let agents: Vec<String> = self.agents.iter().map(|(a, n)| format!("{a} {n}")).collect();
        let span = match &self.span {
            (Some(a), Some(b)) => format!(", {a} to {b}"),
            _ => String::new(),
        };
        line(&mut o, format!("Sessions    {} ({}){span}", self.sessions(), agents.join(", ")));
        line(
            &mut o,
            format!(
                "Tool calls  {}: MCP {} ({}), built-in {} ({})",
                self.calls,
                self.mcp,
                self.pct(self.mcp),
                self.calls - self.mcp,
                self.pct(self.calls - self.mcp)
            ),
        );
        line(&mut o, "            An MCP gate sees only the MCP share. Built-in calls (shell, file edits, fetches) go around it.".into());

        line(&mut o, String::new());
        line(&mut o, "MCP SERVERS CALLED".into());
        if self.servers.is_empty() {
            line(&mut o, "  none".into());
        } else {
            line(&mut o, format!("  {:<28} {:>7} {:>6} {:>12} {:>9}  configured in", "server", "calls", "tools", "side-effect", "sessions"));
            let configured: BTreeMap<&str, &scan::Server> = self.configured.iter().map(|s| (s.name.as_str(), s)).collect();
            let mut rows: Vec<_> = self.servers.iter().collect();
            rows.sort_by_key(|(_, s)| std::cmp::Reverse(s.calls));
            for (name, s) in rows.iter().take(top) {
                let src = configured.get(name.as_str()).map_or("not in a config file (connector or plugin?)".to_string(), |c| c.source.clone());
                line(&mut o, format!("  {:<28} {:>7} {:>6} {:>12} {:>9}  {src}", name, s.calls, s.tools.len(), s.side_effect, s.sessions));
            }
            if rows.len() > top {
                line(&mut o, format!("  … {} more (--top)", rows.len() - top));
            }
        }
        let idle: Vec<&str> = self.configured_names().into_iter().filter(|n| !self.servers.contains_key(*n)).collect();
        if !idle.is_empty() {
            line(&mut o, format!("  configured, never called: {}", idle.join(", ")));
        }

        if !self.configured.is_empty() {
            line(&mut o, String::new());
            line(&mut o, format!("MCP SERVERS CONFIGURED ({})", self.configured.len()));
            for s in &self.configured {
                let warn = if s.inline_secrets.is_empty() { String::new() } else { format!("  ! credential inline: {}", s.inline_secrets.join(", ")) };
                line(&mut o, format!("  {:<28} {:<44} {}{warn}", s.name, s.transport, s.source));
            }
        }

        line(&mut o, String::new());
        line(&mut o, "BUILT-IN TOOLS (outside any MCP gate)".into());
        let mut b: Vec<_> = self.builtin.iter().collect();
        b.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
        let cells: Vec<String> = b.iter().take(top).map(|(t, n)| format!("{t} {n}")).collect();
        line(&mut o, format!("  {}", if cells.is_empty() { "none".into() } else { cells.join(", ") }));
        if !self.shell.is_empty() {
            line(&mut o, "  shell commands with side effects:".into());
            for (label, n) in &self.shell {
                line(&mut o, format!("    {label:<24} {n}"));
            }
        }

        line(&mut o, String::new());
        let touched: usize = self.secret_files.values().flat_map(|m| m.values()).sum();
        line(&mut o, format!("SECRET FILES TOUCHED ({touched} call(s))"));
        for (label, by_tool) in &self.secret_files {
            let tools: Vec<String> = by_tool.iter().map(|(t, n)| format!("{t} {n}")).collect();
            line(&mut o, format!("  {label:<24} {}", tools.join(", ")));
        }

        line(&mut o, String::new());
        let sessions_with: BTreeSet<usize> = self.leaks.values().flat_map(|l| l.sessions.iter().copied()).collect();
        line(&mut o, format!("CREDENTIALS IN TRANSCRIPTS ({} distinct, in {} session file(s))", self.leaks.len(), sessions_with.len()));
        let mut leaks: Vec<_> = self.leaks.iter().collect();
        leaks.sort_by_key(|(_, l)| std::cmp::Reverse(l.sessions.len()));
        for (fp, l) in leaks.iter().take(top) {
            let wher = if l.in_args { "sent by the agent" } else { "in tool output" };
            line(&mut o, format!("  {:<18} {fp}  {} session(s), {wher}", l.kind, l.sessions.len()));
        }
        if !self.leaks.is_empty() {
            line(&mut o, "  Session files keep these values verbatim. Rotate them, and shorten the agent's transcript retention.".into());
        }

        line(&mut o, String::new());
        line(&mut o, "NEXT".into());
        line(&mut o, "  cloakpipe audit --captures ./captures/                 export calls, one directory per server".into());
        line(&mut o, "  cloakpipe infer ./captures/<server>/ --out draft.yaml   draft a contract from that history".into());
        line(&mut o, "  cloakpipe infer ./captures/<server>/ --diff m.yaml      backtest: every past call the contract refuses".into());
        o
    }

    fn to_json(&self) -> Value {
        json!({
            "sessions": self.agents,
            "first": self.span.0,
            "last": self.span.1,
            "calls": { "total": self.calls, "mcp": self.mcp, "builtin": self.calls - self.mcp },
            "mcp_servers": self.servers.iter().map(|(n, s)| json!({
                "server": n, "calls": s.calls, "side_effect_calls": s.side_effect, "sessions": s.sessions, "tools": s.tools,
                "configured": self.configured_names().contains(n.as_str()),
            })).collect::<Vec<_>>(),
            "configured_servers": self.configured.iter().map(|s| json!({
                "server": s.name, "source": s.source, "transport": s.transport,
                "called": self.servers.contains_key(&s.name), "inline_credentials": s.inline_secrets,
            })).collect::<Vec<_>>(),
            "builtin_tools": self.builtin,
            "shell_side_effects": self.shell,
            "secret_files": self.secret_files,
            "credentials": self.leaks.iter().map(|(fp, l)| json!({
                "kind": l.kind, "fingerprint": fp, "sessions": l.sessions.len(), "sent_by_agent": l.in_args,
            })).collect::<Vec<_>>(),
        })
    }
}
