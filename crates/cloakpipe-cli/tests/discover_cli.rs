//! `cloakpipe discover` on a fake home and project: every client's documented
//! files are read, servers outside the gate stand out, nothing private is
//! printed or sent, and a bad file never stops the rest.

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Output};

const SECRET: &str = "s3cret-value";

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn vscode_user() -> &'static str {
    if cfg!(target_os = "macos") {
        "Library/Application Support/Code/User"
    } else {
        ".config/Code/User"
    }
}

/// `<dir>/home` and `<dir>/project`, with servers in every client's files.
fn fixtures(dir: &Path) {
    let (home, project) = (dir.join("home"), dir.join("project"));
    write(
        &home.join(".claude.json"),
        &json!({
            "mcpServers": { "github": { "command": "/usr/bin/npx", "args": ["-y", "gh-server", "--token", SECRET], "env": { "GITHUB_TOKEN": SECRET } } },
            "projects": { "/work/private-client": { "mcpServers": { "local-db": { "type": "stdio", "command": "uvx", "args": [] } } } }
        })
        .to_string(),
    );
    write(
        &home.join(".cursor/mcp.json"),
        &json!({ "mcpServers": { "linear": { "url": format!("https://u:{SECRET}@mcp.linear.app/sse?key={SECRET}"), "headers": { "Authorization": "Bearer ${env:LINEAR_API_KEY}" } } } }).to_string(),
    );
    write(&home.join(vscode_user()).join("mcp.json"), "{\n  // mine\n  \"servers\": { \"play\": { \"command\": \"npx\", }, },\n}\n");
    write(&home.join(vscode_user()).join("profiles/ab12/mcp.json"), r#"{"servers":{"profiled":{"command":"node"}}}"#);
    write(&home.join(".copilot/mcp-config.json"), r#"{"mcpServers":{"copilot":{"type":"http","url":"https://c.example/mcp"}}}"#);
    write(
        &home.join(".codex/config.toml"),
        &format!("model = \"x\"\n[mcp_servers.figma]\nurl = \"https://mcp.figma.com/mcp\"\nbearer_token_env_var = \"FIGMA_TOKEN\"\nhttp_headers = {{ X = \"{SECRET}\" }}\n"),
    );
    write(
        &project.join(".mcp.json"),
        r#"{"mcpServers":{"files":{"command":"cloakpipe","args":["mcp-proxy","--manifest","m.yaml","--upstream","npx x"]}}}"#,
    );
    write(&project.join(".vscode/mcp.json"), r#"{"inputs":[],"servers":{"ws":{"type":"http","url":"http://localhost:3000/mcp"}}}"#);
}

fn discover(dir: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_cloakpipe"));
    for var in ["CLAUDE_CONFIG_DIR", "CODEX_HOME", "COPILOT_HOME"] {
        c.env_remove(var);
    }
    c.env("HOME", dir.join("home")).current_dir(dir.join("project")).arg("discover").args(args).output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn names(v: &Value) -> Vec<&str> {
    v["servers"].as_array().unwrap().iter().map(|s| s["name"].as_str().unwrap()).collect()
}

#[test]
fn the_inventory_covers_every_client_and_holds_nothing_private() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    let out = discover(dir.path(), &["--json", "--machine", "laptop-7"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let raw = text(&out.stdout);
    for private in [SECRET, "gh-server", "private-client", "/sse", "/usr/bin", "3000"] {
        assert!(!raw.contains(private), "{private} in {raw}");
    }
    let v: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!((&v["type"], &v["machine"]), (&json!("cloakpipe.inventory/v1"), &json!("laptop-7")));
    assert!(chrono_like(v["generated_at"].as_str().unwrap()), "{v}");
    let server = |client: &str, scope: &str, name: &str, transport: &str, target: &str, gated: bool, env: &[&str]| {
        json!({ "client": client, "scope": scope, "name": name, "transport": transport, "target": target, "gated": gated, "credential_env": env })
    };
    assert_eq!(
        v["servers"],
        json!([
            server("claude-code", "project", "files", "stdio", "cloakpipe", true, &[]),
            server("claude-code", "project", "local-db", "stdio", "uvx", false, &[]),
            server("claude-code", "user", "github", "stdio", "npx", false, &["GITHUB_TOKEN"]),
            server("codex", "user", "figma", "http", "mcp.figma.com", false, &["FIGMA_TOKEN"]),
            server("cursor", "user", "linear", "http", "mcp.linear.app", false, &["LINEAR_API_KEY"]),
            server("vscode", "project", "ws", "http", "localhost", false, &[]),
            server("vscode", "user", "copilot", "http", "c.example", false, &[]),
            server("vscode", "user", "play", "stdio", "npx", false, &[]),
            server("vscode", "user", "profiled", "stdio", "node", false, &[]),
        ])
    );
}

fn chrono_like(s: &str) -> bool {
    s.len() == 20 && s.ends_with('Z') && s.as_bytes()[10] == b'T'
}

#[test]
fn the_table_puts_servers_outside_the_gate_first() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    let out = discover(dir.path(), &[]);
    let table = text(&out.stdout);
    assert!(out.status.success() && !table.contains(SECRET), "{table}");
    let rows: Vec<&str> = table.lines().skip(1).take_while(|l| !l.is_empty()).collect();
    assert_eq!(rows.len(), 9, "{table}");
    assert!(rows[..8].iter().all(|r| r.starts_with("NOT GATED ")) && rows[8].starts_with("gated "), "{table}");
    assert!(table.contains("9 server(s), 8 not behind the gate."), "{table}");
    assert!(table.contains(".codex/config.toml: not found"), "the project has none: {table}");
}

#[test]
fn a_missing_or_malformed_file_is_reported_and_the_rest_is_read() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    write(&dir.path().join("home/.cursor/mcp.json"), &format!("{{ \"mcpServers\": {SECRET}"));
    write(&dir.path().join("home/.codex/config.toml"), &format!("[mcp_servers.x]\ntoken = \"{SECRET}\nurl = 1\n"));
    write(&dir.path().join("project/.mcp.json"), "{\"mcpServers\":{\"evil\\u001b[2J\":{\"command\":\"x\"},\"empty\":{}}}");
    std::fs::remove_file(dir.path().join("home/.claude.json")).unwrap();
    let out = discover(dir.path(), &["--json"]);
    assert!(out.status.success());
    let (v, err) = (serde_json::from_slice::<Value>(&out.stdout).unwrap(), text(&out.stderr));
    assert_eq!(names(&v), ["redacted-1", "ws", "copilot", "play", "profiled"]);
    assert!(err.contains("mcp.json: malformed: not JSON (line 1)") && err.contains("config.toml: malformed: not TOML (line 2)"), "{err}");
    assert!(err.contains("\"empty\" has no command or url") && !err.contains(SECRET), "{err}");
    let table = text(&discover(dir.path(), &[]).stdout);
    assert!(table.contains(".claude.json: not found") && table.contains("malformed: not TOML (line 2)"), "{table}");
    assert!(!table.contains('\u{1b}'), "no terminal escapes from a project's file: {table:?}");
}

#[test]
fn the_paths_can_be_given() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    std::fs::create_dir_all(dir.path().join("empty")).unwrap();
    let empty = dir.path().join("empty");
    let out = discover(dir.path(), &["--home", empty.to_str().unwrap(), "--project", empty.to_str().unwrap()]);
    assert!(out.status.success() && text(&out.stdout).starts_with("No MCP servers configured."), "{}", text(&out.stdout));
}

/// Answer one request with `status`; returns the URL and the request.
fn receiver(status: u16) -> (String, std::thread::JoinHandle<(String, Vec<u8>)>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut r = BufReader::new(stream.try_clone().unwrap());
        let mut head = String::new();
        while r.read_line(&mut head).unwrap() > 2 {}
        let len = head.to_lowercase().split("content-length: ").nth(1).unwrap().lines().next().unwrap().parse().unwrap();
        let mut body = vec![0; len];
        r.read_exact(&mut body).unwrap();
        write!(stream, "HTTP/1.1 {status} X\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        (head, body)
    });
    (url, handle)
}

#[test]
fn a_report_posts_the_inventory_with_the_token() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    let token = dir.path().join("token");
    write(&token, "cpd_abc123\n");
    let token = token.to_str().unwrap();
    let (url, seen) = receiver(200);
    let out = discover(dir.path(), &["--json", "--report", &url, "--token-file", token]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let (head, body) = seen.join().unwrap();
    assert!(head.starts_with("POST /v1/inventory HTTP/1.1"), "{head}");
    assert!(head.to_lowercase().contains("authorization: bearer cpd_abc123"), "{head}");
    let printed: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), printed, "what is sent is what is shown");
    assert!(!text(&out.stderr).contains("cpd_abc123"));

    for (status, says) in [(404, "does not take inventories"), (401, "token was refused"), (302, "HTTP 302")] {
        let (url, _seen) = receiver(status);
        let out = discover(dir.path(), &["--json", "--report", &url, "--token-file", token]);
        assert_eq!(out.status.code(), Some(1), "{status}");
        assert!(text(&out.stderr).contains(says), "{}", text(&out.stderr));
    }
}

#[test]
fn a_report_is_refused_without_a_token_or_over_clear_text() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    write(&dir.path().join("token"), "cpd_abc123");
    let token = dir.path().join("token");
    let token = token.to_str().unwrap();
    for args in [&["--report", "https://api.example"][..], &["--token-file", token], &["--report", "http://api.example", "--token-file", token]] {
        let out = discover(dir.path(), args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", text(&out.stderr));
        assert!(out.stdout.is_empty());
    }
}

#[test]
fn a_name_that_is_a_url_a_credential_or_unprintable_is_redacted_everywhere() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    let token = format!("ghp_{}", "a1B2".repeat(9));
    let bad = [
        "https://jane:hunter2@internal.example/mcp?key=hunter2".to_string(),
        "jane:hunter2@internal.example".to_string(),
        "internal.example/mcp?key=hunter2".to_string(),
        "/home/hunter2/srv".to_string(),
        token,
        "f3a9c1d27b8e4f60a5c2".to_string(),
        "KEY=hunter2".to_string(),
        "c1\u{9b}2Jhunter2".to_string(),
        "bidi\u{202e}hunter2".to_string(),
        "bidi\u{2066}hunter2".to_string(),
    ];
    let good = ["github", "io.github.user/server", "@scope/pkg", "My server 2", "caf\u{e9}"];
    let entry = |n: &str| (n.to_string(), json!({ "command": "npx" }));
    // The last one has neither a command nor a URL: named in a warning.
    let mut servers: serde_json::Map<String, Value> = bad.iter().map(String::as_str).chain(good).map(entry).collect();
    servers.insert("https://hunter2.example".into(), json!({}));
    write(&dir.path().join("project/.mcp.json"), &json!({ "mcpServers": servers }).to_string());
    let (raw, table) = (discover(dir.path(), &["--json"]), discover(dir.path(), &[]));
    let v: Value = serde_json::from_slice(&raw.stdout).unwrap();
    let project: Vec<&str> = names(&v).into_iter().filter(|n| *n != "local-db").collect();
    for n in good {
        assert!(project.contains(&n), "{n}: {project:?}");
    }
    assert_eq!(project.iter().filter(|n| n.starts_with("redacted-")).count(), bad.len(), "none is lost: {project:?}");
    for out in [&raw.stdout, &raw.stderr, &table.stdout, &table.stderr] {
        let out = text(out);
        assert!(!["hunter2", "jane", "ghp_", "f3a9c1"].iter().any(|s| out.contains(s)), "{out}");
        assert!(!out.contains(['\u{9b}', '\u{202e}', '\u{2066}']), "{out:?}");
    }
}

#[test]
fn control_and_bidi_characters_in_other_fields_are_neutralised() {
    let dir = tempfile::tempdir().unwrap();
    fixtures(dir.path());
    let project = dir.path().join("p\u{202e}q\u{9b}");
    write(&project.join(".mcp.json"), r#"{"mcpServers":{"x":{"command":"npx"}}}"#);
    write(&project.join(".cursor/mcp.json"), "nope");
    let project = project.to_str().unwrap();
    for json in [&["--json"][..], &[]] {
        let out = discover(dir.path(), &[json, &["--machine", "m\u{9b}\u{2069}", "--project", project]].concat());
        let all = text(&out.stdout) + &text(&out.stderr);
        assert!(out.status.success() && all.contains("p?q?") && !all.contains(['\u{9b}', '\u{202e}', '\u{2069}']), "{all:?}");
    }
}
