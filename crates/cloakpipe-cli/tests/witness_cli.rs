//! End to end: `cloakpipe mcp-proxy --witness` has each epoch of the
//! decision ledger countersigned by a local witness, `cloakpipe ledger
//! export` packs the countersignatures and `cloakpipe verify --witness-key`
//! checks them. The witness signs as CloakPipe Cloud does (DSSE,
//! `cloakpipe_receipt`). A witness that is down, slow or missing changes no
//! decision; one that refuses an epoch is loud. No network.
//!
//! Default build only, as `ledger_export_cli.rs`.
#![cfg(not(feature = "certification"))]

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const SECRET: &str = "whsec-witness-test";
const WITNESS: [u8; 32] = [42; 32];

/// A request the witness got: path, signature header, body.
type Seen = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

const CONFLICT: &str = r#"{"error":"witness_conflict","message":"no"}"#;

/// A witness answering `POST` with `status` (200: a countersignature, else
/// `body`, which for a 3xx is where to).
fn witness(status: u16, body: &str) -> (String, Seen) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/v1/gates/g1", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let (log, body) = (seen.clone(), body.to_string());
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            answer(stream, status, &body, &log);
        }
    });
    (base, seen)
}

fn answer(mut stream: std::net::TcpStream, status: u16, refusal: &str, log: &Seen) {
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut head = String::new();
    while r.read_line(&mut head).unwrap_or(0) > 2 {}
    let header = |name: &str| head.lines().find_map(|l| l.split_once(": ").filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_string()));
    let mut body = vec![0; header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0)];
    r.read_exact(&mut body).unwrap();
    let path = head.split(' ').nth(1).unwrap_or_default().to_string();
    let reply = if status == 200 { countersign(&body) } else { refusal.to_string() };
    log.lock().unwrap().push((path, header("cloakpipe-signature").unwrap_or_default(), body));
    let location = if (300..400).contains(&status) { refusal } else { "" };
    let _ = write!(stream, "HTTP/1.1 {status} X\r\nLocation: {location}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}", reply.len());
}

fn countersign(body: &[u8]) -> String {
    let mut statement: Value = serde_json::from_slice(body).unwrap();
    statement.as_object_mut().unwrap().remove("head");
    statement["type"] = "cloakpipe.witness/v1".into();
    statement["witnessed_at"] = chrono::Utc::now().to_rfc3339().into();
    serde_json::to_string(&cloakpipe_receipt::dsse::sign(&statement, &SigningKey::from_bytes(&WITNESS), "ed25519:hint")).unwrap()
}

/// Run `cloakpipe <args>` in `dir`: (exit code, stdout, stderr).
fn run(dir: &Path, args: &[&str], stdin: &str) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloakpipe"));
    for var in ["CLOAKPIPE_RELEASE", "CLOAKPIPE_LEDGER_DB", "CLOAKPIPE_SIGNING_KEY", "CLOAKPIPE_OPERATIONS_DB", "CLOAKPIPE_TASK_CONTEXT"] {
        cmd.env_remove(var);
    }
    let cmd = cmd.current_dir(dir).args(args).env("CLOAKPIPE_HOME", dir.join("home"));
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // A usage error exits before it reads anything.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    let out = child.wait_with_output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// The gate with `extra` flags on three calls, the last one refused.
fn proxy(dir: &Path, extra: &[&str]) -> (i32, String, String) {
    std::fs::write(dir.join("secret"), SECRET).unwrap();
    let script = "while IFS= read -r line; do\n  id=$(printf '%s' \"$line\" | sed 's/^{\"id\":\\([0-9]*\\),.*$/\\1/')\n  printf '{\"id\":%s,\"jsonrpc\":\"2.0\",\"result\":{\"content\":[]}}\\n' \"$id\"\ndone\n";
    std::fs::write(dir.join("tool.sh"), script).unwrap();
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../cloakpipe-release/testdata/support-agent-184.yaml");
    let mut args = vec!["mcp-proxy", "--upstream", "sh tool.sh", "--manifest", manifest.to_str().unwrap()];
    args.extend_from_slice(extra);
    let call = |(id, tool): (u64, &str)| {
        let params = json!({ "name": tool, "arguments": { "ticket": "T-777123" } });
        format!("{}\n", json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params }))
    };
    run(dir, &args, &[(1, "refund"), (2, "refund"), (3, "delete_customer")].map(call).concat())
}

fn decisions(stdout: &str) -> Vec<bool> {
    let mut all: Vec<Value> = stdout.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    all.sort_by_key(|m| m["id"].as_u64());
    all.iter().map(|m| m.get("error").is_none()).collect()
}

fn export(dir: &Path) -> (Value, String) {
    let (code, out, err) = run(dir, &["ledger", "export", "--out", "pack.tar"], "");
    assert_eq!(code, 0, "{err}");
    (serde_json::from_str(out.trim()).unwrap(), err)
}

#[test]
fn epochs_are_countersigned_exported_and_verified() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (url, seen) = witness(200, "");
    let (code, out, err) = proxy(d, &["--witness", &url, "--webhook-secret-file", "secret"]);
    assert_eq!((code, decisions(&out)), (0, vec![true, true, false]), "{err}");
    assert!(err.contains("witness.ok epoch=0") && !err.contains("anchor.failed"), "{err}");

    // Signed like a webhook; digests and counts only.
    let (path, signature, body) = seen.lock().unwrap()[0].clone();
    assert_eq!(path, "/v1/gates/g1/witness");
    assert_eq!(signature, cloakpipe_mcp::events::webhook::sign(SECRET.as_bytes(), timestamp(&signature), &body));
    let request: Value = serde_json::from_slice(&body).unwrap();
    let mut members: Vec<&str> = request.as_object().unwrap().keys().map(String::as_str).collect();
    members.sort();
    assert_eq!(members, ["entries", "epoch", "epoch_digest", "head", "ledger_key_id", "ledger_public_key", "prev_epoch_digest", "type"]);
    assert_eq!(request["type"], "cloakpipe.witness-request/v1");
    assert_eq!((&request["epoch"], &request["prev_epoch_digest"]), (&json!(0), &Value::Null));

    // The whole signed head, and the key that signed it: proof that whoever
    // asks holds the ledger key.
    let gate: Value = serde_json::from_slice(&std::fs::read(d.join("home/gate.key")).unwrap()).unwrap();
    assert_eq!(request["ledger_public_key"], gate["publicKey"]);
    export(d);
    let pack = cloakpipe_verify::ustar::read(&std::fs::read(d.join("pack.tar")).unwrap()).unwrap();
    let epoch = pack.iter().find(|f| f.name == "anchors/epoch-00000000.json").unwrap();
    assert_eq!(request["head"], serde_json::from_slice::<Value>(&epoch.data).unwrap()["epoch"]);

    let public = hex::encode(SigningKey::from_bytes(&WITNESS).verifying_key().to_bytes());
    std::fs::write(d.join("witness.json"), json!({ "keys": [{ "key_id": "k", "public_key": public, "status": "active" }] }).to_string()).unwrap();
    let (code, out, err) = run(d, &["verify", "pack.tar", "--witness-key", "witness.json", "--require-witness"], "");
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("epochs\n") && out.contains("not anchored: epoch 0") && out.contains("result: OK"), "{out}");
    // Another key: refused.
    std::fs::write(d.join("other.json"), json!({ "publicKey": "11".repeat(32) }).to_string()).unwrap();
    let (code, out, _) = run(d, &["verify", "pack.tar", "--witness-key", "other.json"], "");
    assert_eq!(code, 1, "{out}");
    // Required, but with no key to check it.
    assert_eq!(run(d, &["verify", "pack.tar", "--require-witness"], "").0, 2);
}

fn timestamp(signature: &str) -> i64 {
    signature.strip_prefix("t=").unwrap().split(',').next().unwrap().parse().unwrap()
}

#[test]
fn a_conflict_is_loud_and_stays_on_record() {
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let (url, _) = witness(409, CONFLICT);
    let (code, out, err) = proxy(d, &["--witness", &url, "--webhook-secret-file", "secret", "--events-log", "events.jsonl"]);
    assert_eq!((code, decisions(&out)), (0, vec![true, true, false]), "{err}");
    assert!(err.contains("ERROR: witness.conflict epoch=0"), "{err}");
    let events = std::fs::read_to_string(d.join("events.jsonl")).unwrap();
    let event = events.lines().map(|l| serde_json::from_str::<Value>(l).unwrap()).find(|e| e["kind"] == "anchor.failed");
    assert_eq!(event.expect("an event for the operator")["reason"], "witness_conflict");

    let (summary, err) = export(d);
    assert_eq!(summary["witness_conflicts"][0], 0);
    assert!(err.contains("the witness refused epoch(s)"), "{err}");
    let (code, out, _) = run(d, &["verify", "pack.tar"], "");
    assert!(code == 1 && out.contains("epoch 0: the witness refused it"), "{out}");
}

#[test]
fn a_witness_that_does_not_answer_changes_no_decision() {
    // Accepts connections and never replies.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let silent = (format!("http://{}", silent.local_addr().unwrap()), silent);
    for (url, says) in [
        (silent.0.clone(), "error=timed out"),
        (witness(503, CONFLICT).0, "error=HTTP 503"),
        // Not the witness's refusal: retried, never recorded as one.
        (witness(409, "<h1>Conflict</h1>").0, "error=HTTP 409"),
        (witness(409, r#"{"error":"replayed"}"#).0, "error=HTTP 409"),
        (witness(422, r#"{"error":"invalid_epoch"}"#).0, "error=the witness calls the epoch invalid (HTTP 422)"),
        (witness(404, "").0, "witness.unsupported"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let started = Instant::now();
        let (code, out, err) = proxy(dir.path(), &["--witness", &url, "--webhook-secret-file", "secret", "--events-log", "events.jsonl"]);
        assert_eq!((code, decisions(&out)), (0, vec![true, true, false]), "{err}");
        assert!(err.contains(says), "{says}: {err}");
        // Logged only: no event, so nobody is paged.
        let events = std::fs::read_to_string(dir.path().join("events.jsonl")).unwrap();
        assert!(events.contains("decision.deny") && !events.contains("anchor.failed"), "{events}");
        assert!(!err.contains("anchor.failed") && !err.contains("witness.conflict"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(20), "the exit is bounded");
        let (summary, _) = export(dir.path());
        assert!(summary["entries"].as_u64() >= Some(3) && summary.get("witness_conflicts").is_none(), "{summary}");
        let (_, out, _) = run(dir.path(), &["verify", "pack.tar"], "");
        assert!(!out.contains("the witness refused"), "{out}");
    }
}

#[test]
fn the_flags_are_checked_before_anything_runs() {
    let dir = tempfile::tempdir().unwrap();
    for (flags, says) in [
        (&["--witness", "https://api.example/v1/gates/g1"][..], "--witness needs --webhook-secret-file"),
        (&["--witness", "ftp://x", "--webhook-secret-file", "secret"], "--witness: expected an http"),
        (&["--witness", "https://x", "--webhook-secret-file", "secret", "--no-ledger"], "needs the decision ledger"),
        (&["--webhook-secret-file", "secret"], "needs --webhook or --witness"),
    ] {
        let (code, _, err) = proxy(dir.path(), flags);
        assert!(code == 2 && err.contains(says), "{flags:?}: {code} {err}");
    }
}

#[test]
fn a_redirect_is_not_followed() {
    let (elsewhere, reached) = witness(200, "");
    let dir = tempfile::tempdir().unwrap();
    let (url, _) = witness(307, &format!("{elsewhere}/witness"));
    let (code, out, err) = proxy(dir.path(), &["--witness", &url, "--webhook-secret-file", "secret"]);
    assert_eq!((code, decisions(&out)), (0, vec![true, true, false]), "{err}");
    assert!(err.contains("error=HTTP 307"), "a failure to retry: {err}");
    assert!(reached.lock().unwrap().is_empty(), "neither the body nor its signature went elsewhere");
}

#[test]
fn the_gate_checks_countersignatures_with_the_witness_key() {
    let public = hex::encode(SigningKey::from_bytes(&WITNESS).verifying_key().to_bytes());
    for (key, says) in [(public, "witness.ok epoch=0"), ("11".repeat(32), "witness.failed epoch=0")] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("w.json"), json!({ "publicKey": key }).to_string()).unwrap();
        let (url, _) = witness(200, "");
        let (code, _, err) = proxy(dir.path(), &["--witness", &url, "--witness-key", "w.json", "--webhook-secret-file", "secret"]);
        assert!(code == 0 && err.contains(says), "{says}: {err}");
    }
}
