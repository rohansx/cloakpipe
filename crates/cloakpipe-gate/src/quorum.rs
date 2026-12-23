//! Approvals that need several people (`approvers: {from, count}`).
//!
//! A call under a quorum runs only on `count` receipts for that exact call,
//! signed by `count` different approver keys. Keys differ when their key
//! *material* does: one key trusted under two key ids is one approver, and a
//! receipt with two signatures is one receipt. The gate counts what it
//! verified itself, whatever a broker says.
//!
//! The receipts of one approval share an `operationId`: they approve one
//! operation, and a receipt left from an earlier round, still valid, does not
//! count towards the next.
//!
//! Each approver's receipt is a file of its own next to where a single
//! receipt would be: `<fingerprint hex>.<16 hex of the key id>.approval.json`
//! ([`receipt_name`]). The plain `<fingerprint hex>.approval.json` counts too.

use cloakpipe_receipt::approval::{verify_approval, Approval, ApprovalCheck, ApprovalError};
use cloakpipe_receipt::dsse::{parse_rfc3339, Envelope, TrustedKey};
use cloakpipe_release::v1::Quorum;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// `ed25519:` and the first 16 hex characters of SHA-256(public key).
pub fn keyid(public: &[u8; 32]) -> String {
    format!("ed25519:{}", short(public))
}

/// The file an approver's receipt for the call `hex` (fingerprint hex) is
/// kept in when the call needs a quorum. Hex only: nothing from the call or
/// a broker reaches the path.
pub fn receipt_name(hex: &str, public: &[u8; 32]) -> String {
    format!("{hex}.{}.approval.json", short(public))
}

fn short(public: &[u8; 32]) -> String {
    Sha256::digest(public).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// One approver: a key, under every key id it is trusted as.
pub(crate) type Approver = Vec<TrustedKey>;

/// The different approvers among `trusted` who may sign under `quorum`. The
/// quorum's key ids are matched against the key itself, never the id it was
/// configured with.
pub(crate) fn approvers(trusted: &[TrustedKey], quorum: Option<&Quorum>) -> Vec<Approver> {
    let mut by_key: BTreeMap<[u8; 32], Approver> = BTreeMap::new();
    for key in trusted {
        if quorum.is_none_or(|q| q.keys.is_empty() || q.keys.contains(&keyid(&key.public_key))) {
            by_key.entry(key.public_key).or_default().push(key.clone());
        }
    }
    by_key.into_values().collect()
}

/// Which of `approvers` signed `envelope` for the call in `check` (whose own
/// `approvers` is not used), and the approval it carries.
pub(crate) fn signer(envelope: &Envelope, approvers: &[Approver], check: &ApprovalCheck) -> Result<(usize, Approval), ApprovalError> {
    let mut error = ApprovalError::Invalid("no approver key may sign this call".into());
    for (i, approver) in approvers.iter().enumerate() {
        match verify_approval(envelope, &ApprovalCheck { approvers: approver, ..check.clone() }) {
            Ok(a) => return Ok((i, a)),
            // Signed by this approver, and too old: no other key changes that.
            Err(ApprovalError::Expired) => return Err(ApprovalError::Expired),
            Err(e) => error = e,
        }
    }
    Err(error)
}

/// A receipt that verified: who signed it, and what for.
#[derive(Debug, Clone)]
pub(crate) struct Signed<T> {
    pub approver: usize,
    pub approval: Approval,
    pub receipt: T,
}

/// The receipts of one operation that `count` different approvers signed,
/// one per approver, or `None`. Of several complete operations, the one
/// approved last.
pub(crate) fn complete<T>(signed: Vec<Signed<T>>, count: usize) -> Option<Vec<Signed<T>>> {
    let mut operations: BTreeMap<String, BTreeMap<usize, Signed<T>>> = BTreeMap::new();
    for s in signed {
        operations.entry(s.approval.operation_id.clone()).or_default().insert(s.approver, s);
    }
    operations
        .into_iter()
        .filter(|(_, by)| by.len() >= count.max(1))
        .max_by_key(|(id, by)| (by.values().filter_map(|s| parse_rfc3339(&s.approval.approved_at)).max(), id.clone()))
        .map(|(_, by)| by.into_values().collect())
}
