//! Witness countersignatures (`cloakpipe.witness/v1`): another party's
//! signature over one epoch of the decision ledger, saying it saw that epoch
//! and no other in its place.
//!
//! The countersignature is a DSSE envelope (one Ed25519 signature or more
//! over the pre-authentication encoding of its payload). The payload is a
//! flat JSON object:
//!
//! ```json
//! { "type": "cloakpipe.witness/v1", "ledger_key_id": "ed25519:...",
//!   "ledger_public_key": "<64 hex>", "epoch": 12,
//!   "epoch_digest": "sha256:<epoch_hash>", "prev_epoch_digest": "sha256:<prev_epoch>",
//!   "entries": 512, "witnessed_at": "RFC 3339" }
//! ```
//!
//! `ledger_public_key` is the whole key the epoch is signed by: its id is too
//! short to stand for it. `prev_epoch_digest` is null for epoch 0 only. The keyid in the envelope is
//! a hint and is not relied on: a signature counts when it verifies under a
//! key the auditor supplied.

use crate::decisions::keyid;
use crate::time::parse_rfc3339_secs;
use base64::prelude::*;
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Map, Value};

/// The `type` of a countersignature's payload.
pub const WITNESS_KIND: &str = "cloakpipe.witness/v1";

/// What a witness is asked to sign about the epoch head `head`
/// (`cloakpipe.epoch/v1`), signed by `ledger_key`. `None` when a member is
/// missing or the head names another signer.
pub fn claims(head: &Value, ledger_key: &[u8; 32]) -> Option<Map<String, Value>> {
    let epoch = head["epoch"].as_u64()?;
    let entries = head["last_seq"].as_u64()?.checked_sub(head["first_seq"].as_u64()?)?.checked_add(1)?;
    let digest = |k: &str| Some(format!("sha256:{}", head[k].as_str()?));
    let prev = match epoch {
        0 => Value::Null,
        _ => Value::String(digest("prev_epoch")?),
    };
    let signer = head["signer"].as_str().filter(|s| *s == keyid(ledger_key))?;
    let claims = json!({
        "ledger_key_id": signer,
        "ledger_public_key": hex::encode(ledger_key),
        "epoch": epoch,
        "epoch_digest": digest("epoch_hash")?,
        "prev_epoch_digest": prev,
        "entries": entries,
    });
    claims.as_object().cloned()
}

/// Whether `envelope` is a countersignature of `head`, which `ledger_key`
/// signed; the countersignature's own signature is left unchecked. Returns the time it was witnessed (unix seconds).
pub fn check_statement(envelope: &Value, head: &Value, ledger_key: &[u8; 32]) -> Result<i64, String> {
    let statement: Value = serde_json::from_slice(&payload(envelope)?).map_err(|_| "the payload is not JSON")?;
    if statement["type"] != WITNESS_KIND {
        return Err(format!("the payload is not a {WITNESS_KIND}"));
    }
    for (name, expected) in claims(head, ledger_key).ok_or("the epoch head is incomplete or of another key")? {
        // An absent member is not the same as a null one.
        if statement.get(&name) != Some(&expected) {
            return Err(format!("{name} is not this epoch's"));
        }
    }
    statement["witnessed_at"].as_str().and_then(parse_rfc3339_secs).ok_or_else(|| "witnessed_at is not a time".to_string())
}

/// [`check_statement`], and signed by one of `keys`.
pub fn verify(envelope: &Value, head: &Value, ledger_key: &[u8; 32], keys: &[[u8; 32]]) -> Result<i64, String> {
    let at = check_statement(envelope, head, ledger_key)?;
    let payload = payload(envelope)?;
    let payload_type = envelope["payloadType"].as_str().ok_or("no payloadType")?;
    let mut message = format!("DSSEv1 {} {payload_type} {} ", payload_type.len(), payload.len()).into_bytes();
    message.extend_from_slice(&payload);
    let signatures = envelope["signatures"].as_array().ok_or("no signatures")?;
    let signed = signatures.iter().filter_map(|s| Signature::from_slice(&BASE64_STANDARD.decode(s["sig"].as_str()?).ok()?).ok()).any(|sig| {
        keys.iter().any(|k| VerifyingKey::from_bytes(k).is_ok_and(|vk| vk.verify_strict(&message, &sig).is_ok()))
    });
    signed.then_some(at).ok_or_else(|| "no signature by a trusted witness key".to_string())
}

fn payload(envelope: &Value) -> Result<Vec<u8>, String> {
    let encoded = envelope["payload"].as_str().ok_or("not a DSSE envelope")?;
    BASE64_STANDARD.decode(encoded).map_err(|_| "the payload is not base64".to_string())
}

/// The keys in a `--witness-key` file: a key file (`publicKey`; a
/// `privateKey` is never read), or the list a witness publishes at
/// `/.well-known/cloakpipe-witness.json`. A retired key still vouches for
/// what it signed; a key with any status but active or retired does not.
pub fn keys_from_json(src: &str) -> Result<Vec<[u8; 32]>, String> {
    let v: Value = serde_json::from_str(src).map_err(|e| format!("not a key file: {e}"))?;
    let one = std::slice::from_ref(&v);
    let mut keys = Vec::new();
    for k in v["keys"].as_array().map_or(one, Vec::as_slice) {
        if !matches!(k["status"].as_str(), None | Some("active" | "retired")) {
            continue;
        }
        let public = k["publicKey"].as_str().or_else(|| k["public_key"].as_str()).ok_or("no public key")?;
        let public = hex::decode(public.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("a public key must be 64 hex chars")?;
        keys.push(public);
    }
    if keys.is_empty() {
        return Err("no usable key".into());
    }
    Ok(keys)
}
