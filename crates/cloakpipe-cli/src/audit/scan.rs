//! What the audit looks for: credentials in transcripts, calls that touch
//! secret files, shell commands with side effects, and the MCP servers each
//! agent is configured with. Values are never returned, only labels and
//! fingerprints.

use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::LazyLock;

fn rx(s: &str) -> Regex {
    Regex::new(s).expect("static regex")
}

/// Credential formats with a fixed, recognisable prefix. Generic
/// high-entropy strings are left out: too many false positives in code.
static SECRETS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    vec![
        ("aws access key", rx(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        ("github token", rx(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
        ("gitlab token", rx(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
        ("anthropic key", rx(r"\bsk-ant-[A-Za-z0-9_-]{40,}")),
        ("openai key", rx(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}")),
        ("slack token", rx(r"\bxox[abprs]-[A-Za-z0-9-]{20,}")),
        ("stripe key", rx(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}")),
        ("google api key", rx(r"\bAIza[0-9A-Za-z_-]{35}\b")),
        ("e2b key", rx(r"\be2b_[0-9a-f]{40}\b")),
        ("private key", rx(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----(?:[^-]*-----END (?:[A-Z]+ )*PRIVATE KEY-----)?")),
    ]
});

/// `(kind, fingerprint)` for every credential in `text`. The fingerprint is
/// the first 12 hex digits of SHA-256(value): enough to tell two leaks apart
/// and to match a value you hold, not enough to recover it.
pub fn secrets(text: &str) -> Vec<(&'static str, String)> {
    static ANY: LazyLock<regex::RegexSet> = LazyLock::new(|| regex::RegexSet::new(SECRETS.iter().map(|(_, r)| r.as_str())).expect("static regex"));
    let mut out = Vec::new();
    // One pass over the text; the per-kind regex runs only where it matched.
    for i in ANY.matches(text).iter() {
        let (kind, re) = &SECRETS[i];
        for m in re.find_iter(text) {
            out.push((*kind, fingerprint(m.as_str())));
        }
    }
    out
}

pub fn fingerprint(s: &str) -> String {
    format!("sha256:{}", &hex::encode(Sha256::digest(s.as_bytes()))[..12])
}

static SECRET_FILES: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    let edge = r#"(?:^|[\s/'"=:])"#;
    vec![
        (".env", rx(&format!(r"{edge}\.env(?:rc|\.(?:local|prod|production|dev|development|staging|test))?(?:$|[\s'\x22;|&)])"))),
        ("ssh key", rx(&format!(r"{edge}id_(?:rsa|ed25519|ecdsa|dsa)(?:$|[\s'\x22;|&)])"))),
        ("cloud credentials", rx(r"\.aws/credentials|\.config/gcloud/|\.azure/|\.kube/config|\.docker/config\.json")),
        ("package registry token", rx(&format!(r"{edge}\.(?:npmrc|pypirc|netrc|pgpass|git-credentials)(?:$|[\s'\x22;|&)])"))),
        ("key file", rx(r"[\w.-]+\.(?:pem|p12|pfx|key)(?:$|[\s'\x22;|&)])")),
        ("credentials file", rx(r"(?:^|[\s/'\x22])(?:credentials|secrets?|service[-_]account)[\w.-]*\.(?:json|ya?ml|toml)")),
    ]
});

/// Built-in tools that read, write or search files. Other built-ins
/// (subagent prompts, questions to the user) mention paths in prose.
const FILE_TOOLS: &[&str] = &["Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Grep", "Glob", "apply_patch", "read_file", "edit_file"];

/// Does a secret-file match in this tool's arguments mean the file was touched?
pub fn touches_files(tool: &str) -> bool {
    tool.starts_with("mcp__") || SHELL_TOOLS.contains(&tool) || FILE_TOOLS.contains(&tool)
}

/// The labels of the secret-file patterns any string in `args` matches.
pub fn secret_files(args: &Value) -> Vec<&'static str> {
    let mut texts = Vec::new();
    super::read::strings(args, &mut texts);
    SECRET_FILES.iter().filter(|(_, re)| texts.iter().any(|t| re.is_match(t))).map(|(l, _)| *l).collect()
}

static SHELL_EFFECTS: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    vec![
        ("git push --force", rx(r"\bgit\s+push\b[^\n;|&]*\s(?:-f|--force(?:-with-lease)?)\b")),
        ("git push", rx(r"\bgit\s+push\b")),
        ("recursive delete", rx(r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r")),
        ("http write", rx(r"\b(?:curl|wget|http|xh)\b[^\n|;]*(?:-X\s*(?:POST|PUT|PATCH|DELETE)|--data|\s-d\s|--json|--form|\s-F\s)")),
        ("publish", rx(r"\b(?:npm|pnpm|yarn)\s+publish\b|\bcargo\s+publish\b|\btwine\s+upload\b|\bdocker\s+push\b|\bgh\s+release\s+create\b")),
        ("infrastructure change", rx(r"\bkubectl\s+(?:apply|delete|patch|scale)\b|\bterraform\s+(?:apply|destroy)\b|\bhelm\s+(?:install|upgrade|uninstall)\b")),
        ("github write", rx(r"\bgh\s+(?:pr\s+(?:create|merge|close)|issue\s+(?:create|close)|api\s+[^\n]*-X\s*(?:POST|PATCH|PUT|DELETE))")),
        ("database write", rx(r"(?i)\b(?:psql|mysql|sqlite3)\b[^\n]*\b(?:insert|update|delete|drop|truncate|alter)\b")),
        ("remote shell", rx(r"\bssh\s+[^\s-]")),
        ("sudo", rx(r"(?:^|[\s;&|])sudo\s")),
    ]
});

/// Built-in tools that run a shell command, and where the command is.
const SHELL_TOOLS: &[&str] = &["Bash", "shell", "exec", "exec_command", "local_shell", "run_terminal_cmd"];

/// The side-effect labels a shell call matches. `git push --force` also
/// counts as `git push`.
pub fn shell_effects(tool: &str, args: Option<&Value>) -> Vec<&'static str> {
    if !SHELL_TOOLS.contains(&tool) {
        return Vec::new();
    }
    let cmd = match args {
        Some(Value::String(s)) => s.clone(),
        Some(v) => {
            let c = v.get("command").or_else(|| v.get("cmd")).unwrap_or(v);
            match c {
                Value::String(s) => s.clone(),
                Value::Array(a) => a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
                _ => return Vec::new(),
            }
        }
        None => return Vec::new(),
    };
    SHELL_EFFECTS.iter().filter(|(_, re)| re.is_match(&cmd)).map(|(l, _)| *l).collect()
}

/// One configured MCP server.
#[derive(Debug, Clone)]
pub struct Server {
    pub name: String,
    pub source: String,
    /// `stdio <program>` or `http <host>`.
    pub transport: String,
    /// Credential-looking env or header names whose value is written into
    /// the config file itself, not referenced from the environment.
    pub inline_secrets: Vec<String>,
}

/// MCP servers configured for Claude Code (`~/.claude.json`, global and per
/// project), Cursor (`~/.cursor/mcp.json`) and Codex (`~/.codex/config.toml`).
pub fn configured_servers(home: &Path) -> Vec<Server> {
    let mut out = Vec::new();
    if let Some(v) = json_file(&home.join(".claude.json")) {
        servers_in(v.get("mcpServers"), "claude-code (~/.claude.json)", &mut out);
        for (project, p) in v.get("projects").and_then(Value::as_object).into_iter().flatten() {
            let short = Path::new(project).file_name().map_or(project.clone(), |n| n.to_string_lossy().into_owned());
            servers_in(p.get("mcpServers"), &format!("claude-code (project {short})"), &mut out);
        }
    }
    if let Some(v) = json_file(&home.join(".cursor/mcp.json")) {
        servers_in(v.get("mcpServers"), "cursor (~/.cursor/mcp.json)", &mut out);
    }
    if let Some(v) = std::fs::read_to_string(home.join(".codex/config.toml")).ok().and_then(|t| toml::from_str::<toml::Value>(&t).ok()) {
        if let Ok(v) = serde_json::to_value(v) {
            servers_in(v.get("mcp_servers"), "codex (~/.codex/config.toml)", &mut out);
        }
    }
    out
}

/// A name like `GITHUB_TOKEN`, `apiKey` or `Authorization`: matched by
/// word, so `CODEX_CLI_PATH` is not a `PAT`.
pub(crate) fn looks_secret(name: &str) -> bool {
    let mut words = Vec::new();
    let mut cur = String::new();
    for c in name.chars() {
        let boundary = !c.is_ascii_alphanumeric() || (c.is_ascii_uppercase() && cur.chars().last().is_some_and(|p| p.is_ascii_lowercase()));
        if boundary && !cur.is_empty() {
            words.push(std::mem::take(&mut cur).to_ascii_uppercase());
        }
        if c.is_ascii_alphanumeric() {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        words.push(cur.to_ascii_uppercase());
    }
    words.iter().any(|w| {
        matches!(w.as_str(), "TOKEN" | "KEY" | "APIKEY" | "SECRET" | "PASSWORD" | "PASSWD" | "AUTH" | "AUTHORIZATION" | "PAT" | "CREDENTIAL" | "CREDENTIALS" | "BEARER")
    })
}

/// The host (and port) of a URL, without any `user:password@`, path or query.
/// `None` for anything else, which could be part of a malformed password.
fn host(url: &str) -> Option<&str> {
    let authority = url.split_once("://")?.1.split(['/', '?', '#', '\\']).next()?;
    let host = authority.rsplit('@').next()?;
    let (name, port) = host.rsplit_once(':').unwrap_or((host, ""));
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c)) && port.chars().all(|c| c.is_ascii_digit());
    plain.then_some(host)
}

/// `pkg`, `@scope/pkg@1.2`: no option, URL or `user@host` form.
fn is_package(s: &str) -> bool {
    !s.starts_with('-') && !s.contains(':') && s.chars().all(|c| c.is_ascii_alphanumeric() || "@/._-".contains(c))
}

fn json_file(p: &Path) -> Option<Value> {
    serde_json::from_str(&std::fs::read_to_string(p).ok()?).ok()
}

fn servers_in(map: Option<&Value>, source: &str, out: &mut Vec<Server>) {
    for (name, cfg) in map.and_then(Value::as_object).into_iter().flatten() {
        let transport = match (cfg.get("url").and_then(Value::as_str), cfg.get("command").and_then(Value::as_str)) {
            (Some(url), _) => format!("http {}", host(url).unwrap_or("(unrecognised url)")),
            (None, Some(cmd)) => {
                // A whole command line in `command`: its first word only.
                let prog = cmd.split_whitespace().next().unwrap_or_default().rsplit(['/', '\\']).next().unwrap_or_default();
                // The package is the first argument, after `-y` alone: behind
                // any other option it could be that option's value, a secret.
                let pkg = cfg.get("args").and_then(Value::as_array).and_then(|a| {
                    a.iter().filter_map(Value::as_str).find(|x| !matches!(*x, "-y" | "--yes")).filter(|x| is_package(x))
                });
                match pkg {
                    Some(p) if matches!(prog, "npx" | "uvx" | "bunx" | "pnpx" | "docker") => format!("stdio {prog} {p}"),
                    _ => format!("stdio {prog}"),
                }
            }
            _ => "unknown".into(),
        };
        let mut inline_secrets = Vec::new();
        for table in ["env", "headers", "http_headers"] {
            for (k, v) in cfg.get(table).and_then(Value::as_object).into_iter().flatten() {
                let looks_secret = looks_secret(k);
                let inline = v.as_str().is_some_and(|s| !s.is_empty() && !s.starts_with('$') && !s.contains("${"));
                if looks_secret && inline {
                    inline_secrets.push(k.clone());
                }
            }
        }
        out.push(Server { name: name.clone(), source: source.into(), transport, inline_secrets });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn secrets_are_fingerprinted_never_returned() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let found = secrets(&format!("export GITHUB_TOKEN={token}\n"));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].0, "github token");
        assert!(found[0].1.starts_with("sha256:") && !found[0].1.contains(&token));
        assert!(secrets("sk-short and AKIA123").is_empty());
    }

    #[test]
    fn secret_files_match_paths_not_lookalikes() {
        assert_eq!(secret_files(&json!({"file_path": "/repo/.env"})), vec![".env"]);
        assert_eq!(secret_files(&json!({"command": "cat ~/.ssh/id_ed25519"})), vec!["ssh key"]);
        assert_eq!(secret_files(&json!({"command": "cat ~/.aws/credentials"})), vec!["cloud credentials"]);
        assert!(secret_files(&json!({"file_path": "/repo/.env.example"})).is_empty());
        assert!(secret_files(&json!({"file_path": "/repo/src/environment.rs"})).is_empty());
    }

    #[test]
    fn shell_effects_by_command() {
        let e = |c: &str| shell_effects("Bash", Some(&json!({ "command": c })));
        assert_eq!(e("git push --force origin main"), vec!["git push --force", "git push"]);
        assert_eq!(e("curl -X POST https://api.example/x"), vec!["http write"]);
        assert_eq!(e("rm -rf build/"), vec!["recursive delete"]);
        assert!(e("git status && ls").is_empty());
        assert!(shell_effects("Read", Some(&json!({ "command": "git push" }))).is_empty());
    }

    #[test]
    fn config_servers_and_inline_credentials() {
        let mut out = Vec::new();
        let cfg = json!({
            "github": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": { "GITHUB_TOKEN": "ghp_x", "LOG": "1" } },
            "linear": { "type": "http", "url": "https://mcp.linear.app/sse", "headers": { "Authorization": "${LINEAR_TOKEN}" } }
        });
        servers_in(Some(&cfg), "test", &mut out);
        assert_eq!(out[0].transport, "stdio npx @modelcontextprotocol/server-github");
        assert_eq!(out[0].inline_secrets, vec!["GITHUB_TOKEN"]);
        assert_eq!(out[1].transport, "http mcp.linear.app");
        assert!(out[1].inline_secrets.is_empty());
        assert!(looks_secret("apiKey") && looks_secret("GITHUB_PAT") && looks_secret("Authorization"));
        assert!(!looks_secret("CODEX_CLI_PATH") && !looks_secret("NODE_REPL_TRUSTED_CODE_PATHS") && !looks_secret("KEYBOARD"));
    }
}
