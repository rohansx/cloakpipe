//! The gate's side of the ledger witness (`mcp-proxy --witness`,
//! docs/ANCHORING.md): asks another party to countersign one sealed epoch.
//! The request is signed as webhooks and approval requests are
//! ([`crate::events::webhook::sign`]), under the same secret. It carries the
//! signed epoch head and the ledger's public key: digests, counts, a time and
//! signatures, nothing about any call.
//!
//! One attempt per call; the ledger's anchoring thread decides when to ask
//! again ([`cloakpipe_ledger::anchoring`]).

use crate::events::webhook::{sign, SIGNATURE_HEADER};
use cloakpipe_ledger::anchoring::{Witness, WitnessReply};
use cloakpipe_ledger::epoch::EpochHead;
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

/// The `type` of a witness request.
pub const WITNESS_REQUEST: &str = "cloakpipe.witness-request/v1";
/// The `error` of a 409 that refuses an epoch.
const CONFLICT: &str = "witness_conflict";
const TIMEOUT: Duration = Duration::from_secs(5);
/// The largest countersignature read.
const MAX_REPLY: u64 = 64 << 10;

/// A witness that takes signed requests at `url`.
pub fn http_witness(url: String, secret: Vec<u8>) -> Witness {
    // Built on first use, on the thread that asks (never an async runtime's).
    let mut http = None;
    Box::new(move |head, ledger_key| {
        if http.is_none() {
            // A redirect would hand the request and its signature to another
            // address: it is a failure like any other.
            let builder = reqwest::blocking::Client::builder().timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none());
            http = builder.user_agent(concat!("cloakpipe/", env!("CARGO_PKG_VERSION"))).build().ok();
        }
        match &http {
            Some(http) => ask(http, &url, &secret, head, ledger_key).unwrap_or_else(WitnessReply::Failed),
            None => WitnessReply::Failed("no HTTP client".into()),
        }
    })
}

fn ask(http: &reqwest::blocking::Client, url: &str, secret: &[u8], head: &EpochHead, ledger_key: &[u8; 32]) -> Result<WitnessReply, String> {
    let mut request = head.witness_claims(ledger_key).ok_or("the epoch head is incomplete or of another key")?;
    // The signed head shows that whoever asks holds the ledger key.
    request.insert("head".into(), serde_json::to_value(head).map_err(|e| e.to_string())?);
    request.insert("type".into(), Value::String(WITNESS_REQUEST.into()));
    let body = serde_json::to_vec(&request).map_err(|e| e.to_string())?;
    let reply = http
        .post(url)
        .header("Content-Type", "application/json")
        .header(SIGNATURE_HEADER, sign(secret, chrono::Utc::now().timestamp(), &body))
        .body(body)
        .send()
        // The error's kind only: it may name the URL.
        .map_err(|e| if e.is_timeout() { "timed out" } else { "connection failed" }.to_string())?;
    let status = reply.status().as_u16();
    let mut bytes = Vec::new();
    let read = reply.take(MAX_REPLY).read_to_end(&mut bytes);
    let json = || -> Option<Value> { serde_json::from_slice(&bytes).ok().filter(|_| read.is_ok()) };
    match status {
        200 => json().map(WitnessReply::Signed).ok_or_else(|| "the reply is not JSON".to_string()),
        404 => Ok(WitnessReply::Unsupported),
        // A conflict is on record for good, so only the witness saying so
        // counts, not a 409 from a proxy or about something else.
        409 if json().is_some_and(|v| v["error"] == CONFLICT) => Ok(WitnessReply::Conflict),
        422 => Ok(WitnessReply::Invalid("the witness calls the epoch invalid (HTTP 422)".into())),
        status => Err(format!("HTTP {status}")),
    }
}
