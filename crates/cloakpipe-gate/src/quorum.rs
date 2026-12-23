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
/// `approvers` is not used), and the approval it carries. The error is about
/// the receipt as a whole: not that one of the approvers did not sign it.
pub(crate) fn signer(envelope: &Envelope, approvers: &[Approver], check: &ApprovalCheck) -> Result<(usize, Approval), ApprovalError> {
    let verify = |keys: &[TrustedKey]| verify_approval(envelope, &ApprovalCheck { approvers: keys, ..check.clone() });
    verify(&approvers.concat())?;
    let signed = approvers.iter().enumerate().find_map(|(i, keys)| Some((i, verify(keys).ok()?)));
    signed.ok_or_else(|| ApprovalError::Invalid("no single approver signed it".into()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use cloakpipe_receipt::approval::sign_approval;
    use cloakpipe_release::action::fingerprint;
    use cloakpipe_release::ReleaseHash;
    use ed25519_dalek::SigningKey;
    use serde_json::Value;

    /// Whichever approver signed, the error says what is wrong with the
    /// receipt, not that the other approver did not sign it.
    #[test]
    fn a_refused_receipt_is_refused_for_its_own_fault() {
        let release = ReleaseHash([7; 32]);
        let fp = fingerprint(&release, "refund", &Value::Null);
        let keys = [1u8, 2].map(|n| SigningKey::from_bytes(&[n; 32]));
        let public = |k: &SigningKey| k.verifying_key().to_bytes();
        let trusted: Vec<TrustedKey> = keys.iter().map(|k| TrustedKey { keyid: keyid(&public(k)), public_key: public(k) }).collect();
        let release = release.to_string();
        let check = ApprovalCheck { fingerprint: fp, release: &release, tool: "refund", task_id: "t-1", approvers: &[], now: "2026-10-27T12:00:00Z" };
        for k in &keys {
            let a = Approval {
                release: release.clone(),
                tool: "refund".into(),
                task_id: "t-2".into(),
                operation_id: "op-1".into(),
                approver: keyid(&public(k)),
                approved_at: "2026-10-27T11:55:00Z".into(),
                not_after: "2026-10-27T12:10:00Z".into(),
            };
            let envelope = sign_approval(&fp, &a, k, &a.approver);
            let refused = signer(&envelope, &approvers(&trusted, None), &check).unwrap_err().to_string();
            assert!(refused.contains("another task"), "{refused}");
        }
    }
}
