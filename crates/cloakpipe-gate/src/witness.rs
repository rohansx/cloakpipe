//! The gate's side of the ledger witness (`mcp-proxy --witness`,
//! docs/ANCHORING.md): asks another party to countersign one sealed epoch.
//! The request is signed as webhooks and approval requests are
//! ([`crate::events::webhook::sign`]), under the same secret, and carries
//! digests and counts only.
//!
//! One attempt per call; the ledger's anchoring thread decides when to ask
//! again ([`cloakpipe_ledger::anchoring`]).

use crate::events::delivery::client;
use crate::events::webhook::{sign, SIGNATURE_HEADER};
use cloakpipe_ledger::anchoring::{Witness, WitnessReply};
use cloakpipe_ledger::epoch::EpochHead;
use serde_json::Value;
use std::io::Read;
use std::time::Duration;

/// The `type` of a witness request.
pub const WITNESS_REQUEST: &str = "cloakpipe.witness-request/v1";
const TIMEOUT: Duration = Duration::from_secs(5);
/// The largest countersignature read.
const MAX_REPLY: u64 = 64 << 10;

/// A witness that takes signed requests at `url`.
pub fn http_witness(url: String, secret: Vec<u8>) -> Witness {
    // Built on first use, on the thread that asks (never an async runtime's).
    let mut http = None;
    Box::new(move |head| {
        if http.is_none() {
            http = client(TIMEOUT);
        }
        match &http {
            Some(http) => ask(http, &url, &secret, head).unwrap_or_else(WitnessReply::Failed),
            None => WitnessReply::Failed("no HTTP client".into()),
        }
    })
}

fn ask(http: &reqwest::blocking::Client, url: &str, secret: &[u8], head: &EpochHead) -> Result<WitnessReply, String> {
    let mut request = head.witness_claims().ok_or("the epoch head is incomplete")?;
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
    match reply.status().as_u16() {
        200 => {
            let mut bytes = Vec::new();
            reply.take(MAX_REPLY).read_to_end(&mut bytes).map_err(|_| "the reply could not be read")?;
            serde_json::from_slice(&bytes).map(WitnessReply::Signed).map_err(|_| "the reply is not JSON".to_string())
        }
        404 => Ok(WitnessReply::Unsupported),
        409 => Ok(WitnessReply::Conflict),
        status => Err(format!("HTTP {status}")),
    }
}
