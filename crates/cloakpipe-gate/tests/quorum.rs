//! Approvals that need several people (`approvers: {from, count}`): the gate
//! counts different approver keys among the receipts it verified itself for
//! this exact call, and nothing else counts.

use cloakpipe_gate::quorum::{keyid, receipt_name};
use cloakpipe_gate::{ApprovedCall, Denial, GateConfigError, GateMode, ToolGate};
use cloakpipe_receipt::approval::{approval_statement, sign_approval, Approval};
use cloakpipe_receipt::dsse::{self, Envelope, TrustedKey};
use cloakpipe_release::action::{fingerprint, ToolCallFingerprint};
use cloakpipe_release::v1::Manifest;
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::Path;

const NOW: &str = "2026-10-27T12:00:00Z";
const FROM: &str = "2026-10-27T11:55:00Z";
const UNTIL: &str = "2026-10-27T12:10:00Z";

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn public(n: u8) -> [u8; 32] {
    key(n).verifying_key().to_bytes()
}

fn id(n: u8) -> String {
    keyid(&public(n))
}

fn trusted(keys: &[u8]) -> Vec<TrustedKey> {
    keys.iter().map(|n| TrustedKey { keyid: id(*n), public_key: public(*n) }).collect()
}

/// Refunds over 100 need `approvers`.
fn manifest(approvers: &str) -> Manifest {
    let src = format!(
        "release: refunds\nversion: \"1\"\ntools:\n  refund:\n    args: {{ amount: {{ type: integer, required: true }} }}\n    \
         approval: {{ when: \"amount > 100\", approvers: {approvers}, ttl: 15m }}\n"
    );
    Manifest::parse_str(&src, Path::new(".")).unwrap()
}

/// Any two of the keys 1, 2 and 3.
fn two_of_three() -> Manifest {
    manifest(&format!("{{ from: [\"{}\", \"{}\", \"{}\"], count: 2 }}", id(1), id(2), id(3)))
}

struct World {
    manifest: Manifest,
    dir: tempfile::TempDir,
}

impl World {
    fn new(manifest: Manifest) -> Self {
        Self { manifest, dir: tempfile::tempdir().unwrap() }
    }

    fn gate(&self, approvers: Vec<TrustedKey>) -> ToolGate {
        ToolGate::from_manifest(GateMode::Enforce, &self.manifest)
            .with_task_context(Some(json!({"taskId": "t-1"})))
            .unwrap()
            .with_approvals(self.dir.path(), approvers)
    }

    fn fp(&self, amount: u64) -> ToolCallFingerprint {
        fingerprint(&self.manifest.digest(), "refund", &refund(amount))
    }

    fn approval(&self, approver: &str) -> Approval {
        Approval {
            release: self.manifest.digest().to_string(),
            tool: "refund".into(),
            task_id: "t-1".into(),
            operation_id: "op-1".into(),
            approver: approver.into(),
            approved_at: FROM.into(),
            not_after: UNTIL.into(),
        }
    }

    /// Key `n`'s receipt for a $350 refund, changed by `edit`, in its own file.
    fn sign(&self, n: u8, edit: impl FnOnce(&mut Approval)) {
        let mut a = self.approval(&id(n));
        edit(&mut a);
        self.put(&receipt_name(&self.fp(350).hex(), &public(n)), &sign_approval(&self.fp(350), &a, &key(n), &id(n)));
    }

    fn put(&self, name: &str, envelope: &Envelope) {
        std::fs::write(self.dir.path().join(name), serde_json::to_vec(envelope).unwrap()).unwrap();
    }

    fn plain(&self) -> String {
        format!("{}.approval.json", self.fp(350).hex())
    }

    /// What the gate decides for a $350 refund, trusting keys 1, 2 and 3.
    fn decide(&self) -> Result<ApprovedCall, Denial> {
        decide(&self.gate(trusted(&[1, 2, 3])))
    }
}

fn refund(amount: u64) -> Value {
    json!({"amount": amount})
}

fn decide(gate: &ToolGate) -> Result<ApprovedCall, Denial> {
    gate.authorize("refund", Some(&refund(350)), NOW).map(|a| a.approval.expect("an approved call"))
}

// ── enough ──────────────────────────────────────────────────────────────

#[test]
fn two_receipts_by_two_keys_approve_the_call() {
    let w = World::new(two_of_three());
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
    w.sign(1, |_| {});
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired), "one of two");
    w.sign(3, |_| {});
    let approved = w.decide().unwrap();
    assert_eq!(approved.operation_id, "op-1");
    assert_eq!(approved.co_receipts.len(), 1, "both receipts are accounted for");
    assert_ne!(approved.co_receipts[0], approved.receipt_digest);
    // Another amount is another call, and needs its own two.
    let g = w.gate(trusted(&[1, 2, 3]));
    assert_eq!(g.check("refund", Some(&refund(351)), NOW), Err(Denial::ApprovalRequired));
    // Below the condition nothing is needed.
    assert_eq!(g.check("refund", Some(&refund(50)), NOW), Ok(()));
}

#[test]
fn a_receipt_in_the_plain_file_counts_as_one() {
    let w = World::new(two_of_three());
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(1)), &key(1), &id(1)));
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
    w.sign(2, |_| {});
    assert!(w.decide().is_ok());
}

#[test]
fn a_group_accepts_any_trusted_keys() {
    let w = World::new(manifest("{ from: [\"slack:#leads\"], count: 2 }"));
    w.sign(1, |_| {});
    assert_eq!(decide(&w.gate(trusted(&[1, 2]))), Err(Denial::ApprovalRequired));
    w.sign(2, |_| {});
    assert!(decide(&w.gate(trusted(&[1, 2]))).is_ok());
}

// ── the same approver is one approver ───────────────────────────────────

#[test]
fn the_same_key_twice_is_one_approver() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    // A second, different receipt by key 1, in the plain file and in key 2's.
    let again = Approval { approved_at: "2026-10-27T11:56:00Z".into(), ..w.approval(&id(1)) };
    let again = sign_approval(&w.fp(350), &again, &key(1), &id(1));
    w.put(&w.plain(), &again);
    w.put(&receipt_name(&w.fp(350).hex(), &public(2)), &again);
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
}

#[test]
fn two_key_ids_with_the_same_key_material_are_one_approver() {
    let w = World::new(manifest("{ from: [\"slack:#leads\"], count: 2 }"));
    let as_id = |keyid: &str| TrustedKey { keyid: keyid.into(), public_key: public(1) };
    let sign_as = |keyid: &str| sign_approval(&w.fp(350), &w.approval(keyid), &key(1), keyid);
    w.put(&w.plain(), &sign_as("dana"));
    w.put(&receipt_name(&w.fp(350).hex(), &public(1)), &sign_as("eve"));
    let g = w.gate(vec![as_id("dana"), as_id("eve"), trusted(&[2]).remove(0)]);
    assert_eq!(decide(&g), Err(Denial::ApprovalRequired));
    // And such a pair alone can never make two: the gate does not start.
    let g = w.gate(vec![as_id("dana"), as_id("eve")]);
    assert_eq!(g.ready(), Err(GateConfigError::TooFewApprovers { tool: "refund".into(), required: 2, trusted: 1 }));
}

#[test]
fn one_receipt_with_two_signatures_is_one_approval() {
    let w = World::new(two_of_three());
    let statement = approval_statement(&w.fp(350), &w.approval(&id(1)));
    let mut both = dsse::sign(&statement, &key(1), &id(1));
    both.signatures.extend(dsse::sign(&statement, &key(2), &id(2)).signatures);
    w.put(&w.plain(), &both);
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
}

// ── receipts that do not count ──────────────────────────────────────────

#[test]
fn an_expired_receipt_does_not_count() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    w.sign(2, |a| (a.approved_at, a.not_after) = ("2026-10-27T11:40:00Z".into(), "2026-10-27T11:55:00Z".into()));
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
    w.sign(3, |_| {});
    assert!(w.decide().is_ok(), "an expired one does not spoil two valid ones");
}

#[test]
fn receipts_for_different_calls_do_not_add_up() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    // Key 2 approved $3,500, and that receipt is filed as the $350 call's.
    let other = sign_approval(&w.fp(3500), &w.approval(&id(2)), &key(2), &id(2));
    w.put(&receipt_name(&w.fp(350).hex(), &public(2)), &other);
    assert_eq!(w.decide(), Err(Denial::ApprovalInvalid));
    // Nor another task's, tool's or release's.
    let edits: [fn(&mut Approval); 3] =
        [|a| a.task_id = "t-2".into(), |a| a.tool = "payout".into(), |a| a.release = format!("sha256:{}", "0".repeat(64))];
    for edit in edits {
        w.sign(2, edit);
        assert_eq!(w.decide(), Err(Denial::ApprovalInvalid));
    }
}

#[test]
fn receipts_of_different_operations_do_not_add_up() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    w.sign(2, |a| a.operation_id = "op-2".into());
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired));
    w.sign(3, |a| a.operation_id = "op-2".into());
    assert_eq!(w.decide().unwrap().operation_id, "op-2");
}

#[test]
fn a_receipt_valid_for_longer_than_the_ttl_does_not_count() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    w.sign(2, |a| a.not_after = "2026-10-27T13:00:00Z".into());
    assert_eq!(w.decide(), Err(Denial::ApprovalInvalid));
}

#[test]
fn a_trusted_key_the_manifest_does_not_list_does_not_count() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    w.sign(4, |_| {});
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(4)), &key(4), &id(4)));
    assert_eq!(decide(&w.gate(trusted(&[1, 2, 4]))), Err(Denial::ApprovalInvalid));
    // Listing binds the key itself: a key given under a listed id is not it.
    let posing = TrustedKey { keyid: id(2), public_key: public(4) };
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(2)), &key(4), &id(2)));
    assert_eq!(decide(&w.gate(vec![trusted(&[1]).remove(0), posing])), Err(Denial::ApprovalInvalid));
}

#[test]
fn listed_keys_bind_when_one_approval_is_enough() {
    let w = World::new(manifest(&format!("{{ from: [\"{}\"], count: 1 }}", id(1))));
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(2)), &key(2), &id(2)));
    assert_eq!(w.decide(), Err(Denial::ApprovalInvalid));
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(1)), &key(1), &id(1)));
    assert_eq!(w.decide().map(|a| a.co_receipts), Ok(vec![]));
}

#[test]
fn a_denial_holds_over_enough_approvals() {
    let w = World::new(two_of_three());
    w.sign(1, |_| {});
    w.sign(2, |_| {});
    assert!(w.decide().is_ok());
    let marker = json!({"fingerprint": w.fp(350).to_string(), "status": "denied", "notAfter": UNTIL});
    std::fs::write(w.dir.path().join(format!("{}.denied.json", w.fp(350).hex())), marker.to_string()).unwrap();
    assert_eq!(w.decide(), Err(Denial::ApprovalDenied));
}

// ── start-up and the request ────────────────────────────────────────────

#[test]
fn a_gate_that_could_never_reach_the_quorum_does_not_start() {
    let w = World::new(two_of_three());
    let few = |trusted| Err(GateConfigError::TooFewApprovers { tool: "refund".into(), required: 2, trusted });
    assert_eq!(w.gate(trusted(&[1, 2])).ready(), Ok(()));
    assert_eq!(w.gate(trusted(&[1])).ready(), few(1));
    assert_eq!(w.gate(trusted(&[1, 1])).ready(), few(1));
    assert_eq!(w.gate(trusted(&[1, 4])).ready(), few(1), "key 4 is not listed");
}

#[test]
fn the_request_says_how_many_must_sign() {
    let w = World::new(two_of_three());
    let g = w.gate(trusted(&[1, 2, 3]));
    assert_eq!(g.approval_request("refund", Some(&refund(350))).unwrap().required, Some(2));
    let w = World::new(manifest("[\"slack:#leads\"]"));
    assert_eq!(w.gate(trusted(&[1])).approval_request("refund", Some(&refund(350))).unwrap().required, None);
}

#[test]
fn a_list_of_approvers_still_needs_one_receipt_by_any_trusted_key() {
    let w = World::new(manifest(&format!("[\"{}\"]", id(1))));
    w.sign(2, |_| {});
    assert_eq!(w.decide(), Err(Denial::ApprovalRequired), "a quorum's file name means nothing here");
    w.put(&w.plain(), &sign_approval(&w.fp(350), &w.approval(&id(2)), &key(2), &id(2)));
    assert_eq!(w.decide().map(|a| a.co_receipts), Ok(vec![]));
}
