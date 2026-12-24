//! `cloakpipe discover`: the MCP servers this machine's coding agents are
//! configured with, and which of them run behind the gate (docs/DISCOVER.md).
//!
//! It reads the documented configuration files of Claude Code, Cursor,
//! VS Code and Codex and changes none of them. A server is described by its
//! name (unless that looks private), its transport, the program's base name or the URL's host, and the
//! names of the credential variables it uses: never arguments, paths,
//! queries or values. With `--report` the same inventory is uploaded.
//!
//! Exit codes follow `release`: 0 ok (a missing or malformed file is
//! reported, not fatal), 1 the inventory was not accepted, 2 usage.

use crate::audit::scan::{looks_secret, secrets};
use crate::events::endpoint;
use crate::gate::secret_file;
use crate::keys::{finish, rfc3339, usage, Res};
use crate::release::{EXIT_INVALID, EXIT_OK};
use clap::Args;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

const INVENTORY_KIND: &str = "cloakpipe.inventory/v1";
const REPORT_PATH: &str = "/v1/inventory";
const REPORT_TIMEOUT: Duration = Duration::from_secs(10);
/// A target that cannot be named without repeating something private.
const UNKNOWN: &str = "unknown";

#[derive(Debug, Args)]
pub struct DiscoverArgs {
    /// Print the inventory as JSON (cloakpipe.inventory/v1)
    #[arg(long)]
    pub json: bool,
    /// Upload the inventory to this API (POST <URL>/v1/inventory). Off by
    /// default: without it nothing leaves the machine.
    #[arg(long, value_name = "URL", requires = "token_file")]
    pub report: Option<String>,
    /// File holding the inventory token --report authenticates with
    #[arg(long = "token-file", value_name = "FILE", requires = "report")]
    pub token_file: Option<PathBuf>,
    /// Name of this machine in the inventory (default: its hostname)
    #[arg(long, value_name = "LABEL")]
    pub machine: Option<String>,
    /// Project whose configuration files are read too (repeatable; default:
    /// the current directory)
    #[arg(long = "project", value_name = "DIR")]
    pub projects: Vec<PathBuf>,
    /// Home directory to read instead of yours ($CLAUDE_CONFIG_DIR,
    /// $CODEX_HOME and $COPILOT_HOME are then ignored)
    #[arg(long, value_name = "DIR")]
    pub home: Option<PathBuf>,
}

pub fn run(a: DiscoverArgs) -> i32 {
    finish(discover(&a))
}

fn discover(a: &DiscoverArgs) -> Res<i32> {
    // Checked before anything is read.
    let upload = match (&a.report, &a.token_file) {
        (Some(url), Some(file)) => Some((report_url(url)?, secret_file("--token-file", file)?)),
        _ => None,
    };
    let machine = match a.machine.as_deref().map(str::trim) {
        Some("") => return Err(usage("--machine: the label is empty")),
        Some(m) => m.to_string(),
        None => hostname().ok_or_else(|| usage("cannot read this machine's hostname: name it with --machine"))?,
    };
    let dirs = Dirs::new(a)?;
    let files: Vec<Found> = sources(&dirs).into_iter().map(read_source).collect();
    let inventory = Inventory {
        kind: INVENTORY_KIND,
        machine: show(&machine),
        generated_at: rfc3339(chrono::Utc::now()),
        // The same entry in two files says nothing more.
        servers: files.iter().flat_map(|f| f.servers.iter().cloned()).collect::<BTreeSet<_>>().into_iter().collect(),
    };
    if a.json {
        println!("{}", serde_json::to_string_pretty(&inventory).expect("an inventory serialises"));
        for f in files.iter().filter(|f| !f.problems.is_empty()) {
            eprintln!("warning: {}: {}", show(&f.path.display().to_string()), f.problems.join("; "));
        }
    } else {
        print!("{}", render(&files));
    }
    match upload {
        Some((url, token)) => send(&url, &token, &inventory),
        None => Ok(EXIT_OK),
    }
}

// ── The inventory ───────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct Inventory {
    #[serde(rename = "type")]
    kind: &'static str,
    machine: String,
    generated_at: String,
    servers: Vec<Server>,
}

/// One configured server. Field order is the sort order.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct Server {
    client: &'static str,
    scope: &'static str,
    name: String,
    transport: &'static str,
    /// The program's base name, or the URL's host.
    target: String,
    gated: bool,
    /// Names of environment variables that look like credentials.
    credential_env: Vec<String>,
}

// ── Where the clients keep their servers ────────────────────────────────

struct Dirs {
    home: PathBuf,
    /// Holds `.claude.json`.
    claude: PathBuf,
    codex: PathBuf,
    copilot: PathBuf,
    projects: Vec<PathBuf>,
}

impl Dirs {
    fn new(a: &DiscoverArgs) -> Res<Self> {
        let var = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let own = a.home.is_none();
        let home = a.home.clone().or_else(|| var("HOME")).or_else(|| var("USERPROFILE"));
        let home = home.ok_or_else(|| usage("no home directory: pass --home"))?;
        let moved = |name: &str, default: PathBuf| var(name).filter(|_| own).unwrap_or(default);
        let projects = if a.projects.is_empty() {
            vec![std::env::current_dir().map_err(|e| usage(format_args!("cannot read the current directory: {e}; pass --project")))?]
        } else {
            a.projects.clone()
        };
        Ok(Self {
            claude: moved("CLAUDE_CONFIG_DIR", home.clone()),
            codex: moved("CODEX_HOME", home.join(".codex")),
            copilot: moved("COPILOT_HOME", home.join(".copilot")),
            home,
            projects,
        })
    }
}

/// VS Code's user directory, relative to the home directory.
fn vscode_user_dir() -> &'static str {
    if cfg!(target_os = "macos") {
        "Library/Application Support/Code/User"
    } else if cfg!(windows) {
        "AppData/Roaming/Code/User"
    } else {
        ".config/Code/User"
    }
}

struct Source {
    client: &'static str,
    scope: &'static str,
    path: PathBuf,
    /// The member holding the servers, by name.
    member: &'static str,
}

/// Every file read, in the order it is reported.
fn sources(d: &Dirs) -> Vec<Source> {
    let mut out = Vec::new();
    let mut add = |client, scope, path, member| out.push(Source { client, scope, path, member });
    add("claude-code", "user", d.claude.join(".claude.json"), "mcpServers");
    add("cursor", "user", d.home.join(".cursor/mcp.json"), "mcpServers");
    let vscode = d.home.join(vscode_user_dir());
    add("vscode", "user", vscode.join("mcp.json"), "servers");
    // A named profile has its own file.
    let profiles = std::fs::read_dir(vscode.join("profiles")).into_iter().flatten().flatten();
    let mut profiles: Vec<PathBuf> = profiles.map(|p| p.path().join("mcp.json")).filter(|p| p.is_file()).collect();
    profiles.sort();
    for p in profiles {
        add("vscode", "user", p, "servers");
    }
    add("vscode", "user", d.copilot.join("mcp-config.json"), "mcpServers");
    add("codex", "user", d.codex.join("config.toml"), "mcp_servers");
    for p in &d.projects {
        add("claude-code", "project", p.join(".mcp.json"), "mcpServers");
        add("cursor", "project", p.join(".cursor/mcp.json"), "mcpServers");
        add("vscode", "project", p.join(".vscode/mcp.json"), "servers");
        add("codex", "project", p.join(".codex/config.toml"), "mcp_servers");
    }
    // In the home directory, a project file can be the user's own.
    let mut seen = BTreeSet::new();
    out.retain(|s| seen.insert(s.path.clone()));
    out
}

// ── Reading one file ────────────────────────────────────────────────────

struct Found {
    path: PathBuf,
    servers: Vec<Server>,
    missing: bool,
    /// What could not be read. Never quotes the file.
    problems: Vec<String>,
    /// Servers whose name is not repeated.
    redacted: usize,
}

fn read_source(s: Source) -> Found {
    let mut found = Found { path: s.path.clone(), servers: Vec::new(), missing: false, problems: Vec::new(), redacted: 0 };
    let text = match std::fs::read_to_string(&s.path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            found.missing = true;
            return found;
        }
        Err(e) => {
            found.problems.push(format!("cannot read: {e}"));
            return found;
        }
    };
    let config = if s.path.extension().is_some_and(|e| e == "toml") { parse_toml(&text) } else { parse_json(&text) };
    let config = match config {
        Ok(c) => c,
        Err(why) => {
            found.problems.push(format!("malformed: {why}"));
            return found;
        }
    };
    if !config.is_object() {
        found.problems.push("malformed: not an object".into());
        return found;
    }
    servers_in(&s, s.scope, config.get(s.member), &mut found);
    // ~/.claude.json also keeps each project's private servers.
    if s.client == "claude-code" && s.scope == "user" {
        for project in config.get("projects").and_then(Value::as_object).into_iter().flat_map(|p| p.values()) {
            servers_in(&s, "project", project.get(s.member), &mut found);
        }
    }
    found
}

fn servers_in(s: &Source, scope: &'static str, map: Option<&Value>, found: &mut Found) {
    let map = match map {
        None | Some(Value::Null) => return,
        Some(Value::Object(m)) => m,
        Some(_) => return found.problems.push(format!("malformed: {} is not a table of servers", s.member)),
    };
    for (name, cfg) in map {
        let name = if is_plain_name(name) {
            name.clone()
        } else {
            // Numbered, so that two of them stay two.
            found.redacted += 1;
            format!("redacted-{}", found.redacted)
        };
        match describe(cfg) {
            Some((transport, target)) => found.servers.push(Server {
                client: s.client,
                scope,
                name,
                transport,
                target,
                gated: is_gated(cfg),
                credential_env: credential_env(cfg),
            }),
            None => found.problems.push(format!("server \"{name}\" has no command or url")),
        }
    }
}

/// The parser's own message may quote the file, so only the line is given.
fn parse_toml(text: &str) -> Result<Value, String> {
    let v: toml::Value = toml::from_str(text).map_err(|e| match e.span() {
        Some(at) => format!("not TOML (line {})", text.as_bytes()[..at.start.min(text.len())].iter().filter(|b| **b == b'\n').count() + 1),
        None => "not TOML".to_string(),
    })?;
    serde_json::to_value(v).map_err(|_| "not a configuration".to_string())
}

/// JSON, else JSON with comments and trailing commas: VS Code accepts both.
fn parse_json(text: &str) -> Result<Value, String> {
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text)
        .or_else(|_| serde_json::from_str(&strip_comments(text)))
        .map_err(|e| format!("not JSON (line {})", e.line()))
}

/// Drop `//` and `/* */` comments and trailing commas outside strings. Line
/// breaks are kept, so an error still names the right line.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_string = false;
    while let Some(c) = chars.next() {
        if in_string {
            out.push(c);
            match c {
                '\\' => out.extend(chars.next()),
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match (c, chars.peek()) {
            ('/', Some('/')) => {
                while chars.next_if(|c| *c != '\n').is_some() {}
            }
            ('/', Some('*')) => {
                chars.next();
                let mut last = ' ';
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push(c);
                    }
                    if last == '*' && c == '/' {
                        break;
                    }
                    last = c;
                }
            }
            ('}' | ']', _) => {
                let end = out.trim_end().len();
                if out[..end].ends_with(',') {
                    out.remove(end - 1);
                }
                out.push(c);
            }
            _ => {
                in_string = c == '"';
                out.push(c);
            }
        }
    }
    out
}

// ── Describing one server ───────────────────────────────────────────────

/// The transport and target; `None` for an entry with neither a command nor
/// a URL.
fn describe(cfg: &Value) -> Option<(&'static str, String)> {
    let text = |k: &str| cfg.get(k).and_then(Value::as_str);
    let stdio = cfg.get("type").and_then(Value::as_str) == Some("stdio");
    match (text("url").filter(|_| !stdio), text("command")) {
        (Some(url), _) => Some(("http", host(url).unwrap_or_else(|| UNKNOWN.into()))),
        (None, Some(command)) => Some(("stdio", program(command).unwrap_or_else(|| UNKNOWN.into()))),
        (None, None) => None,
    }
}

/// The host alone: no credentials, port, path or query. `None` when the URL
/// does not parse to a plain host (it may be built from variables).
fn host(url: &str) -> Option<String> {
    let url = reqwest::Url::parse(url).ok()?;
    let host = url.host_str()?;
    host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_[]:".contains(c)).then(|| host.to_string())
}

/// The base name of the program a command starts. A command is a path or,
/// in some configurations, a whole command line. With both a space and a
/// separator the two cannot be told apart, and a piece of a path could pass
/// for the program: `None`.
fn program(command: &str) -> Option<String> {
    let command = command.trim();
    if command.contains(char::is_whitespace) && command.contains(['/', '\\']) {
        return None;
    }
    let name = command.split_whitespace().next()?.rsplit(['/', '\\']).next()?;
    let plain = !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "._-+".contains(c));
    (plain && !is_credential(name)).then(|| name.to_string())
}

/// Text that is a credential by its format, or has a word that is long and
/// mixes letters and digits as only generated ones do.
fn is_credential(text: &str) -> bool {
    let generated = |w: &str| w.len() >= 20 && w.chars().any(|c| c.is_ascii_digit()) && w.chars().any(|c| c.is_ascii_alphabetic());
    !secrets(text).is_empty() || text.split(|c: char| !c.is_ascii_alphanumeric()).any(generated)
}

/// Whether a server's name can be repeated. Names are free text, and people
/// use URLs with credentials in them, or paste a key: only what looks like a
/// plain name or a registry one (`@scope/name`) passes.
fn is_plain_name(name: &str) -> bool {
    let rest = name.strip_prefix('@').unwrap_or(name);
    let chars = rest.chars().all(|c| c.is_alphanumeric() || " ._-+()/".contains(c));
    chars && !rest.starts_with(['/', '.']) && rest.matches('/').count() <= 1 && name.chars().count() <= 100 && !is_credential(name)
}

/// Whether the entry starts `cloakpipe mcp-proxy` with a manifest (directly,
/// or through a launcher such as `docker run` or `npx`). A gate reached by
/// URL cannot be told from any other server, and counts as not gated; so does
/// an entry with a URL and a command, as the client may use either.
fn is_gated(cfg: &Value) -> bool {
    let stdio = matches!(cfg.get("type").map(Value::as_str), None | Some(Some("stdio" | "local")));
    if !stdio || cfg.get("url").is_some_and(|u| !u.is_null()) {
        return false;
    }
    let command = cfg.get("command").and_then(Value::as_str).unwrap_or_default();
    let args = cfg.get("args").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str);
    let mut words = command.split_whitespace().chain(args);
    let is_cloakpipe = |w: &str| {
        let base = w.rsplit(['/', '\\']).next().unwrap_or_default();
        matches!(base.split([':', '@']).next(), Some("cloakpipe" | "cloakpipe.exe"))
    };
    words.any(is_cloakpipe)
        && words.any(|w| w == "mcp-proxy")
        && words.any(|w| w == "--manifest" || w.starts_with("--manifest="))
}

/// The credential variables an entry sets, forwards or refers to. A name is
/// kept only when it is shaped like one: Codex's `bearer_token_env_var` can
/// hold a token pasted by mistake.
fn credential_env(cfg: &Value) -> Vec<String> {
    let mut names: Vec<&str> = Vec::new();
    let table = |k: &str| cfg.get(k).and_then(Value::as_object).into_iter().flatten();
    names.extend(table("env").map(|(k, _)| k.as_str()));
    names.extend(table("env_http_headers").filter_map(|(_, v)| v.as_str()));
    names.extend(cfg.get("bearer_token_env_var").and_then(Value::as_str));
    let forwarded = cfg.get("env_vars").and_then(Value::as_array).into_iter().flatten();
    names.extend(forwarded.filter_map(|v| v.as_str().or_else(|| v.get("name")?.as_str())));
    references(cfg, &mut names);
    let found: BTreeSet<&str> = names.into_iter().filter(|n| is_variable(n) && looks_secret(n) && secrets(n).is_empty()).collect();
    found.into_iter().map(str::to_string).collect()
}

fn is_variable(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit()) && !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// `${NAME}`, `${NAME:-default}` and `${env:NAME}` in any string of `v`.
fn references<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    static REFERENCE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\$\{(?:env:)?([A-Za-z_][A-Za-z0-9_]*)(?::-[^}]*)?\}").expect("static regex"));
    match v {
        Value::String(s) => out.extend(REFERENCE.captures_iter(s).filter_map(|c| c.get(1)).map(|m| m.as_str())),
        Value::Array(a) => a.iter().for_each(|v| references(v, out)),
        Value::Object(o) => o.values().for_each(|v| references(v, out)),
        _ => {}
    }
}

// ── The table ───────────────────────────────────────────────────────────

/// Text safe to display: no control characters (C0, C1), and none that
/// reorder the text around them.
fn show(s: &str) -> String {
    let bidi = |c| matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    s.chars().map(|c| if c.is_control() || bidi(c) { '?' } else { c }).collect()
}

fn render(files: &[Found]) -> String {
    let mut rows: Vec<(&Server, &Path)> = files.iter().flat_map(|f| f.servers.iter().map(|s| (s, f.path.as_path()))).collect();
    // What needs attention comes first.
    rows.sort_by_key(|(s, path)| (s.gated, *s, *path));
    let ungated = rows.iter().filter(|(s, _)| !s.gated).count();
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str("No MCP servers configured.\n");
    } else {
        let mut table = vec![["GATE", "CLIENT", "SCOPE", "SERVER", "TRANSPORT", "TARGET", "CREDENTIALS", "FILE"].map(String::from)];
        table.extend(rows.iter().map(|(s, path)| {
            [
                if s.gated { "gated" } else { "NOT GATED" }.to_string(),
                s.client.to_string(),
                s.scope.to_string(),
                s.name.clone(),
                s.transport.to_string(),
                s.target.clone(),
                if s.credential_env.is_empty() { "-".to_string() } else { s.credential_env.join(",") },
                show(&path.display().to_string()),
            ]
        }));
        out.push_str(&columns(&table));
        out.push_str(&format!("\n{} server(s), {ungated} not behind the gate.\n", rows.len()));
    }
    out.push_str("\nFiles:\n");
    let mut by_state: BTreeMap<PathBuf, String> = BTreeMap::new();
    for f in files {
        let state = match (f.missing, f.problems.is_empty()) {
            (true, _) => "not found".to_string(),
            (false, true) => format!("{} server(s)", f.servers.len()),
            (false, false) => format!("{} server(s); {}", f.servers.len(), f.problems.join("; ")),
        };
        by_state.insert(f.path.clone(), state);
    }
    for (path, state) in by_state {
        out.push_str(&format!("  {}: {state}\n", show(&path.display().to_string())));
    }
    if ungated > 0 {
        out.push_str("\nPut a server behind the gate: https://github.com/rohansx/cloakpipe/blob/main/docs/HOSTS.md\n");
    }
    out
}

fn columns<const N: usize>(rows: &[[String; N]]) -> String {
    let width: [usize; N] = std::array::from_fn(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0));
    let line = |r: &[String; N]| {
        let cells: Vec<String> = r.iter().zip(width).map(|(c, w)| format!("{c:<w$}")).collect();
        format!("{}\n", cells.join("  ").trim_end())
    };
    rows.iter().map(line).collect()
}

// ── Reporting ───────────────────────────────────────────────────────────

/// The token is a bearer credential: it is sent in clear text only to this
/// machine.
fn report_url(url: &str) -> Res<reqwest::Url> {
    let url = endpoint("--report", url, REPORT_PATH)?;
    let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    if url.scheme() == "https" || local {
        Ok(url)
    } else {
        Err(usage("--report: expected an https:// URL (the token would be sent in clear text)"))
    }
}

fn send(url: &reqwest::Url, token: &str, inventory: &Inventory) -> Res<i32> {
    let refused = |why: &str| {
        eprintln!("error: the inventory was not accepted: {why}");
        Ok(EXIT_INVALID)
    };
    let http = reqwest::blocking::Client::builder()
        .timeout(REPORT_TIMEOUT)
        // A redirected POST turns into a GET that proves nothing.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!("cloakpipe/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| usage(format_args!("cannot build the HTTP client: {e}")))?;
    let status = match http.post(url.clone()).bearer_auth(token).json(inventory).send() {
        Ok(r) => r.status(),
        Err(e) if e.is_timeout() => return refused("timed out"),
        Err(e) if e.is_builder() => return Err(usage("--token-file: the token cannot be sent in a header")),
        Err(_) => return refused("connection failed"),
    };
    match status.as_u16() {
        200..=299 => {
            eprintln!("reported {} server(s) as {:?} to {}", inventory.servers.len(), inventory.machine, url.host_str().unwrap_or_default());
            Ok(EXIT_OK)
        }
        401 | 403 => refused(&format!("HTTP {}: the token was refused", status.as_u16())),
        404 => refused("HTTP 404: this server does not take inventories"),
        other => refused(&format!("HTTP {other}")),
    }
}

/// This machine's name: the kernel's on Linux, else the `hostname` command.
fn hostname() -> Option<String> {
    let clean = |s: String| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    std::fs::read_to_string("/proc/sys/kernel/hostname").ok().and_then(clean).or_else(|| {
        let out = std::process::Command::new("hostname").output().ok()?;
        clean(String::from_utf8(out.stdout).ok()?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn comments_and_trailing_commas_are_dropped_outside_strings_only() {
        let v = parse_json("{ // a\n \"u\": \"https://x/*y*/,]\", /* b\n */ \"l\": [1, 2, ], \"q\": \"\\\"//\", }").unwrap();
        assert_eq!(v, json!({ "u": "https://x/*y*/,]", "l": [1, 2], "q": "\"//" }));
        assert_eq!(parse_json("{\n\"a\": }").unwrap_err(), "not JSON (line 2)");
        assert_eq!(parse_toml("a = 1\nb = \"sk-secret\nc = 2").unwrap_err(), "not TOML (line 2)");
    }

    #[test]
    fn a_target_is_a_base_name_or_a_host() {
        let t = |v: Value| describe(&v).map(|(_, t)| t);
        assert_eq!(t(json!({ "command": "npx -y x --token s3cret" })).unwrap(), "npx");
        assert_eq!(t(json!({ "command": "/usr/local/bin/npx" })).unwrap(), "npx");
        assert_eq!(t(json!({ "command": "C:\\bin\\node.exe" })).unwrap(), "node.exe");
        assert_eq!(t(json!({ "command": "API_KEY=s3cret npx" })).unwrap(), UNKNOWN);
        assert_eq!(t(json!({ "url": "https://me:pw@host.example.com:8443/p?key=s3cret" })).unwrap(), "host.example.com");
        assert_eq!(t(json!({ "url": "${BASE:-https://x}/mcp" })).unwrap(), UNKNOWN);
        assert_eq!(t(json!({ "url": "unix:///tmp/server.sock" })).unwrap(), UNKNOWN);
        assert_eq!(t(json!({ "type": "stdio", "command": "uvx", "url": "https://x" })).unwrap(), "uvx");
        assert_eq!(t(json!({ "args": [] })), None);
    }

    #[test]
    fn a_path_with_spaces_leaks_no_part_of_itself() {
        for command in ["C:\\Users\\Jane Doe\\srv.exe", "/home/u/Acme Secret/run", "Acme Secret/run", "npx -y /home/u/Acme", "/usr/bin/npx @acme/pkg"] {
            assert_eq!(program(command), None, "{command}");
        }
    }

    #[test]
    fn a_url_is_never_gated_by_a_command() {
        let args = json!(["mcp-proxy", "--manifest", "m.yaml"]);
        for (key, value) in [("url", json!("https://x.example/mcp")), ("url", json!("")), ("type", json!("http")), ("type", json!("sse"))] {
            let mut cfg = json!({ "command": "cloakpipe", "args": args });
            assert!(is_gated(&cfg));
            cfg[key] = value;
            assert!(!is_gated(&cfg), "{cfg}");
        }
        // Named, but only as part of a type that is stdio all the same.
        assert!(!is_gated(&json!({ "type": "stdio", "url": "https://x", "command": "cloakpipe", "args": args })));
        assert!(is_gated(&json!({ "type": "local", "command": "cloakpipe", "args": args })));
    }

    #[test]
    fn only_a_gate_with_a_manifest_counts() {
        let g = |command: &str, args: &[&str]| is_gated(&json!({ "command": command, "args": args }));
        assert!(g("cloakpipe", &["mcp-proxy", "--manifest", "m.yaml", "--upstream", "npx x"]));
        assert!(g("/opt/cloakpipe", &["--config", "c.toml", "mcp-proxy", "--manifest=m.yaml"]));
        assert!(g("docker", &["run", "-i", "ghcr.io/rohansx/cloakpipe:0.16", "mcp-proxy", "--manifest", "/m.yaml"]));
        assert!(!g("cloakpipe", &["mcp-proxy", "--upstream", "npx x"]), "nothing is enforced without a manifest");
        assert!(!g("cloakpipe", &["mcp"]));
        assert!(!g("npx", &["-y", "cloakpipe-lookalike", "mcp-proxy", "--manifest", "m"]));
    }

    #[test]
    fn credentials_are_names_never_values() {
        let pasted = format!("ghp_{}", "a1B2".repeat(9));
        let c = |v: Value| credential_env(&v);
        assert_eq!(c(json!({ "env": { "GITHUB_TOKEN": "x", "LOG": "1", "DB": "${env:DB_PASSWORD}" } })), ["DB_PASSWORD", "GITHUB_TOKEN"]);
        assert_eq!(c(json!({ "headers": { "Authorization": "Bearer ${API_KEY:-none}" } })), ["API_KEY"]);
        assert_eq!(c(json!({ "bearer_token_env_var": "FIGMA_TOKEN", "env_vars": ["A_SECRET", { "name": "B_KEY", "source": "local" }],
            "env_http_headers": { "X-Key": "C_KEY" } })), ["A_SECRET", "B_KEY", "C_KEY", "FIGMA_TOKEN"]);
        assert!(c(json!({ "bearer_token_env_var": pasted, "headers": { "Authorization": "Bearer s3cret" } })).is_empty());
    }
}
