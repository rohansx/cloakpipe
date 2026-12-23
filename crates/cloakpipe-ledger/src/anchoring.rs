//! Scheduled anchoring of the decision ledger, off the request path.
//!
//! An [`AnchorScheduler`] seals new decision entries into the next epoch
//! ([`crate::epoch`]) every N entries and/or every T, then anchors each epoch
//! with every configured authority (an RFC 3161 TSA, Sigstore Rekor). The
//! clients verify each answer offline before it is kept, with the same code
//! auditors run. An epoch that is missing an anchor is retried after
//! [`AnchorPolicy::retry`], and in later runs too, since the state lives in
//! the ledger database. [`AnchorLoop`] runs a scheduler on its own thread
//! with its own database connection, so the gate never waits for an
//! anchor. Every failure is reported as an `anchor.failed` line.
//!
//! With a witness ([`Anchorer::with_witness`]) the same thread also has each
//! epoch countersigned by another party, after its anchors. A witness that
//! fails is logged and asked again later and later (up to
//! [`WITNESS_MAX_RETRY`]); one that refuses an epoch as contradicting its own
//! record is reported as `witness.conflict`, and that is stored with the epoch.

use cloakpipe_anchor::anchor::rekor::RekorClient;
use cloakpipe_anchor::anchor::rfc3161::TsaClient;
use cloakpipe_anchor::receipt::ExternalReceipt;
use ed25519_dalek::SigningKey;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::epoch::{receipt_kind, EpochHead, StoredEpoch};
use crate::gate_key::GateKey;
use crate::store::{LedgerStore, StoreError};

/// What a witness answered about one epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WitnessReply {
    /// Its countersignature: a DSSE envelope over `cloakpipe.witness/v1`.
    Signed(serde_json::Value),
    /// It has countersigned an epoch this one contradicts.
    Conflict,
    /// It does not witness ledgers; not asked again in this run.
    Unsupported,
    /// It calls this epoch invalid: asked again later, on its own.
    Invalid(String),
    /// No answer this time; the epochs after it wait too.
    Failed(String),
}

/// Asks a witness about one epoch, given the ledger's public key. Called on the scheduler's thread, so it
/// may block, for a bounded time.
pub type Witness = Box<dyn FnMut(&EpochHead, &[u8; 32]) -> WitnessReply + Send>;

/// The longest wait before a failing witness is asked again.
pub const WITNESS_MAX_RETRY: Duration = Duration::from_secs(3600);
/// Epochs witnessed in one go, for how long at most, and the pause before
/// the next ones of a backlog: anchoring gets its turn, and a witness that
/// limits requests per minute is not flooded.
const WITNESS_BATCH: usize = 20;
const WITNESS_BUDGET: Duration = Duration::from_secs(10);
const WITNESS_PAUSE: Duration = Duration::from_secs(15);

/// The authorities an epoch is anchored with, and its witness.
pub struct Anchorer {
    tsa: Option<TsaClient>,
    rekor: Option<RekorClient>,
    witness: Option<Witness>,
    /// Keys a countersignature must verify under to be kept; empty: only
    /// what it says is checked.
    witness_keys: Vec<[u8; 32]>,
}

impl Anchorer {
    /// With neither, epochs are sealed but not anchored (a witness may
    /// still countersign them).
    pub fn new(tsa: Option<TsaClient>, rekor: Option<RekorClient>) -> Self {
        Self { tsa, rekor, witness: None, witness_keys: Vec::new() }
    }

    /// Also have every epoch countersigned by `witness`. With `keys`, only a
    /// countersignature that verifies under one of them is kept, and a
    /// stored one that does not is asked for again.
    pub fn with_witness(self, witness: Witness, keys: Vec<[u8; 32]>) -> Self {
        Self { witness: Some(witness), witness_keys: keys, ..self }
    }

    /// The anchor kinds configured, sorted.
    pub fn kinds(&self) -> Vec<&'static str> {
        let mut k = Vec::new();
        if self.rekor.is_some() {
            k.push("rekor");
        }
        if self.tsa.is_some() {
            k.push("rfc3161");
        }
        k
    }

    /// Anchor `head` with every configured authority it has no receipt
    /// from yet: the new receipts, and `(kind, error)` per failure.
    pub fn anchor(
        &self,
        head: &EpochHead,
        have: &[ExternalReceipt],
        signer: &SigningKey,
    ) -> (Vec<ExternalReceipt>, Vec<(&'static str, String)>) {
        let artifact = head.artifact();
        let has = |kind: &str| have.iter().any(|r| receipt_kind(r) == kind);
        let (mut got, mut failed) = (Vec::new(), Vec::new());
        if let Some(tsa) = self.tsa.as_ref().filter(|_| !has("rfc3161")) {
            match tsa.anchor_artifact(&head.id(), &artifact) {
                Ok(r) => got.push(r),
                Err(e) => failed.push(("rfc3161", e.to_string())),
            }
        }
        if let Some(rekor) = self.rekor.as_ref().filter(|_| !has("rekor")) {
            match rekor.anchor_artifact(&head.id(), &artifact, signer) {
                Ok(r) => got.push(r),
                Err(e) => failed.push(("rekor", e.to_string())),
            }
        }
        (got, failed)
    }
}

/// When to seal and how often to retry a missing anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorPolicy {
    /// Seal once this many entries are unsealed.
    pub every: Option<u64>,
    /// Seal whatever is unsealed once this long has passed since the last
    /// seal (or since start).
    pub interval: Option<Duration>,
    /// Wait this long before asking an authority again after it failed.
    pub retry: Duration,
}

/// What a scheduler did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorEvent {
    Sealed { epoch: u64, first_seq: u64, last_seq: u64 },
    Anchored { epoch: u64, first_seq: u64, last_seq: u64, kinds: Vec<&'static str> },
    Failed { epoch: u64, first_seq: u64, last_seq: u64, kind: &'static str, error: String },
    Witnessed { epoch: u64, first_seq: u64, last_seq: u64 },
    /// The witness gave no usable answer; it is asked again. Not a
    /// [`Self::Failed`]: an outage is no reason to page anyone.
    WitnessFailed { epoch: u64, first_seq: u64, last_seq: u64, error: String },
    /// The witness holds a countersignature this epoch contradicts: the
    /// ledger was rewritten, restored from an old copy, or its key is used
    /// by another gate.
    WitnessConflict { epoch: u64, first_seq: u64, last_seq: u64 },
    /// The witness does not support witnessing.
    WitnessUnsupported,
    /// Epochs signed by an earlier gate key are not sent: a request carries
    /// the public key, and the ledger only has that key's id.
    WitnessSkipped { epochs: usize },
}

impl fmt::Display for AnchorEvent {
    /// The stderr line the gate prints.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AnchorEvent::Sealed { epoch, first_seq, last_seq } => {
                write!(f, "anchor.sealed epoch={epoch} seq={first_seq}..{last_seq}")
            }
            AnchorEvent::Anchored { epoch, first_seq, last_seq, kinds } => {
                write!(f, "anchor.ok epoch={epoch} seq={first_seq}..{last_seq} anchors={}", kinds.join(","))
            }
            AnchorEvent::Failed { epoch, first_seq, last_seq, kind, error } => {
                write!(f, "anchor.failed epoch={epoch} seq={first_seq}..{last_seq} anchor={kind} error={error}")
            }
            AnchorEvent::Witnessed { epoch, first_seq, last_seq } => {
                write!(f, "witness.ok epoch={epoch} seq={first_seq}..{last_seq}")
            }
            AnchorEvent::WitnessFailed { epoch, first_seq, last_seq, error } => {
                write!(f, "witness.failed epoch={epoch} seq={first_seq}..{last_seq} error={error} (asked again later)")
            }
            AnchorEvent::WitnessConflict { epoch, first_seq, last_seq } => {
                write!(
                    f,
                    "ERROR: witness.conflict epoch={epoch} seq={first_seq}..{last_seq}: the witness has countersigned a different history of this ledger. \
                     The ledger was rewritten or restored from an old copy, or another gate uses its key. Recorded in the ledger and its exports."
                )
            }
            AnchorEvent::WitnessUnsupported => {
                write!(f, "witness.unsupported: the server does not witness ledgers (HTTP 404); not asked again in this run")
            }
            AnchorEvent::WitnessSkipped { epochs } => {
                write!(f, "witness.skipped epochs={epochs}: signed by an earlier gate key, so the witness cannot be asked about them")
            }
        }
    }
}

/// Seals and anchors epochs of one ledger. Drive it with [`Self::tick`].
pub struct AnchorScheduler {
    store: LedgerStore,
    key: GateKey,
    anchorer: Anchorer,
    policy: AnchorPolicy,
    last_seal: Instant,
    /// Epoch -> when an anchor for it last failed.
    failed_at: HashMap<u64, Instant>,
    /// When the witness may be asked again, and its failures in a row.
    witness_after: Option<Instant>,
    witness_failures: u32,
    /// Epochs the witness called invalid: when to ask again, and how often it
    /// did. They hold up no other epoch.
    invalid: HashMap<u64, (Instant, u32)>,
    /// Epochs whose stored countersignature does not verify; `None` until
    /// they are looked for.
    doubtful: Option<VecDeque<EpochHead>>,
}

impl AnchorScheduler {
    /// `started` is when the interval starts counting.
    pub fn new(store: LedgerStore, key: GateKey, anchorer: Anchorer, policy: AnchorPolicy, started: Instant) -> Self {
        Self { store, key, anchorer, policy, last_seal: started, failed_at: HashMap::new(), witness_after: None, witness_failures: 0, invalid: HashMap::new(), doubtful: None }
    }

    /// Seal if due, then anchor every epoch missing an anchor whose retry
    /// time has come.
    pub fn tick(&mut self, now: Instant) -> Result<Vec<AnchorEvent>, StoreError> {
        let mut events = Vec::new();
        let unsealed = self.unsealed()?;
        let due = unsealed > 0
            && (self.policy.every.is_some_and(|n| unsealed >= n.max(1))
                || self.policy.interval.is_some_and(|i| now.saturating_duration_since(self.last_seal) >= i));
        if due {
            self.seal(now, &mut events)?;
        }
        self.anchor_pending(Some(now), &mut events)?;
        self.witness_pending(Some(now), &mut events)?;
        Ok(events)
    }

    /// Seal whatever is unsealed and try every missing anchor once, retry
    /// times ignored (at shutdown).
    pub fn flush(&mut self) -> Result<Vec<AnchorEvent>, StoreError> {
        let mut events = Vec::new();
        let now = Instant::now();
        if self.unsealed()? > 0 {
            self.seal(now, &mut events)?;
        }
        self.anchor_pending(None, &mut events)?;
        self.witness_pending(None, &mut events)?;
        Ok(events)
    }

    fn unsealed(&self) -> Result<u64, StoreError> {
        let next = self.store.next_unsealed_seq()?;
        Ok(match self.store.decision_head_seq()? {
            Some(head) if head >= next => head - next + 1,
            _ => 0,
        })
    }

    fn seal(&mut self, now: Instant, events: &mut Vec<AnchorEvent>) -> Result<(), StoreError> {
        if let Some(h) = self.store.seal_epoch(&self.key, chrono::Utc::now())? {
            events.push(AnchorEvent::Sealed { epoch: h.epoch, first_seq: h.first_seq, last_seq: h.last_seq });
        }
        self.last_seal = now;
        Ok(())
    }

    /// `now: None` ignores retry times.
    fn anchor_pending(&mut self, now: Option<Instant>, events: &mut Vec<AnchorEvent>) -> Result<(), StoreError> {
        let wanted = self.anchorer.kinds();
        let pending: Vec<StoredEpoch> = self
            .store
            .epochs()?
            .into_iter()
            .filter(|e| {
                let have = e.kinds();
                wanted.iter().any(|k| !have.contains(k))
            })
            .collect();
        for e in pending {
            let h = &e.head;
            if let (Some(now), Some(at)) = (now, self.failed_at.get(&h.epoch)) {
                if now.saturating_duration_since(*at) < self.policy.retry {
                    continue;
                }
            }
            let (got, failed) = self.anchorer.anchor(h, &e.anchors, self.key.signing_key());
            let error = (!failed.is_empty())
                .then(|| failed.iter().map(|(k, e)| format!("{k}: {e}")).collect::<Vec<_>>().join("; "));
            self.store.add_epoch_anchors(h.epoch, got, error)?;
            if failed.is_empty() {
                self.failed_at.remove(&h.epoch);
                let kinds = self.store.epochs()?.into_iter().find(|s| s.head.epoch == h.epoch).map(|s| s.kinds());
                events.push(AnchorEvent::Anchored {
                    epoch: h.epoch,
                    first_seq: h.first_seq,
                    last_seq: h.last_seq,
                    kinds: kinds.unwrap_or_default(),
                });
            } else {
                self.failed_at.insert(h.epoch, now.unwrap_or_else(Instant::now));
                for (kind, error) in failed {
                    events.push(AnchorEvent::Failed {
                        epoch: h.epoch,
                        first_seq: h.first_seq,
                        last_seq: h.last_seq,
                        kind,
                        error,
                    });
                }
            }
        }
        Ok(())
    }

    /// Ask the witness about the epochs it has not answered for, oldest
    /// first, stopping when it gives no answer. `now: None` ignores retry times.
    fn witness_pending(&mut self, now: Option<Instant>, events: &mut Vec<AnchorEvent>) -> Result<(), StoreError> {
        let Some(witness) = self.anchorer.witness.as_mut() else { return Ok(()) };
        let waiting = matches!((now, self.witness_after), (Some(now), Some(after)) if now < after);
        let keys = &self.anchorer.witness_keys;
        let (ledger_key, signer) = (self.key.public_key(), self.key.keyid());
        if self.doubtful.is_none() {
            let (own, earlier): (Vec<_>, Vec<_>) = self.store.epochs()?.into_iter().partition(|e| e.head.signer == signer);
            let skipped = earlier.iter().filter(|e| e.witness.is_none() && e.witness_conflict.is_none()).count();
            if skipped > 0 {
                events.push(AnchorEvent::WitnessSkipped { epochs: skipped });
            }
            let bad = |e: &StoredEpoch| {
                e.witness_conflict.is_none() && e.witness.as_ref().is_some_and(|w| check(w, &e.head, &ledger_key, keys).is_err())
            };
            self.doubtful = Some(own.into_iter().filter(bad).map(|e| e.head).collect());
        }
        let doubtful = self.doubtful.get_or_insert_default();
        let invalid = &mut self.invalid;
        let mut heads = Vec::new();
        if !waiting {
            // Enough that invalid epochs cannot crowd out the others.
            heads = self.store.unwitnessed_epochs(&signer, WITNESS_BATCH + invalid.len())?;
            heads.extend(doubtful.iter().cloned());
            heads.retain(|h| !matches!((now, invalid.get(&h.epoch)), (Some(now), Some((after, _))) if now < *after));
            heads.sort_by_key(|h| invalid.contains_key(&h.epoch));
            heads.truncate(WITNESS_BATCH);
        }
        let started = Instant::now();
        let mut pause = (heads.len() == WITNESS_BATCH).then_some(WITNESS_PAUSE);
        for h in heads {
            if started.elapsed() > WITNESS_BUDGET {
                pause = Some(WITNESS_PAUSE);
                break;
            }
            let (epoch, first_seq, last_seq) = (h.epoch, h.first_seq, h.last_seq);
            match checked(witness(&h, &ledger_key), &h, &ledger_key, keys) {
                WitnessReply::Signed(envelope) => {
                    self.store.set_epoch_witness(epoch, Ok(&envelope))?;
                    events.push(AnchorEvent::Witnessed { epoch, first_seq, last_seq });
                }
                WitnessReply::Conflict => {
                    let at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                    self.store.set_epoch_witness(epoch, Err(at))?;
                    events.push(AnchorEvent::WitnessConflict { epoch, first_seq, last_seq });
                }
                WitnessReply::Unsupported => {
                    events.push(AnchorEvent::WitnessUnsupported);
                    self.anchorer.witness = None;
                    return Ok(());
                }
                WitnessReply::Invalid(error) => {
                    let refused = invalid.get(&epoch).map_or(0, |(_, n)| *n);
                    invalid.insert(epoch, (now.unwrap_or(started) + backoff(self.policy.retry, refused), refused + 1));
                    events.push(AnchorEvent::WitnessFailed { epoch, first_seq, last_seq, error });
                    self.witness_failures = 0;
                    continue;
                }
                WitnessReply::Failed(error) => {
                    pause = Some(backoff(self.policy.retry, self.witness_failures));
                    self.witness_failures += 1;
                    events.push(AnchorEvent::WitnessFailed { epoch, first_seq, last_seq, error });
                    break;
                }
            }
            self.witness_failures = 0;
            doubtful.retain(|d| d.epoch != epoch);
            invalid.remove(&epoch);
        }
        if !waiting {
            self.witness_after = pause.map(|p| now.unwrap_or(started) + p);
        }
        Ok(())
    }
}

/// `retry`, doubled for every failure before this one.
fn backoff(retry: Duration, failures: u32) -> Duration {
    retry.saturating_mul(1 << failures.min(16)).min(WITNESS_MAX_RETRY)
}

/// A countersignature is kept only if it is about `head` and, with `keys`,
/// signed by one of them.
fn checked(reply: WitnessReply, head: &EpochHead, ledger_key: &[u8; 32], keys: &[[u8; 32]]) -> WitnessReply {
    let WitnessReply::Signed(envelope) = reply else { return reply };
    match check(&envelope, head, ledger_key, keys) {
        Ok(_) => WitnessReply::Signed(envelope),
        Err(e) => WitnessReply::Failed(format!("the reply does not countersign this epoch: {e}")),
    }
}

fn check(envelope: &serde_json::Value, head: &EpochHead, ledger_key: &[u8; 32], keys: &[[u8; 32]]) -> Result<i64, String> {
    let head = serde_json::to_value(head).expect("an epoch serializes");
    if keys.is_empty() {
        cloakpipe_verify::witness::check_statement(envelope, &head, ledger_key)
    } else {
        cloakpipe_verify::witness::verify(envelope, &head, ledger_key, keys)
    }
}

/// How often the background loop looks for work.
const POLL: Duration = Duration::from_millis(200);

/// A scheduler on its own thread. Lines go to stderr as
/// `cloakpipe: anchor.…`.
pub struct AnchorLoop {
    stop: mpsc::Sender<()>,
    handle: std::thread::JoinHandle<()>,
}

impl AnchorLoop {
    /// Open the ledger at `path` (a connection of its own) and start.
    pub fn spawn(path: &str, key: GateKey, anchorer: Anchorer, policy: AnchorPolicy) -> Result<Self, StoreError> {
        Self::spawn_with(path, key, anchorer, policy, |_| {})
    }

    /// [`Self::spawn`], also handing every [`AnchorEvent`] to `on_event`
    /// (on the loop's thread; e.g. to raise an `anchor.failed` gate event).
    pub fn spawn_with(
        path: &str,
        key: GateKey,
        anchorer: Anchorer,
        policy: AnchorPolicy,
        on_event: impl Fn(&AnchorEvent) + Send + 'static,
    ) -> Result<Self, StoreError> {
        let store = LedgerStore::open(path)?;
        let mut sched = AnchorScheduler::new(store, key, anchorer, policy, Instant::now());
        let (stop, stopped) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let report = |r: Result<Vec<AnchorEvent>, StoreError>| match r {
                Ok(events) => {
                    for e in events {
                        eprintln!("cloakpipe: {e}");
                        on_event(&e);
                    }
                }
                Err(e) => eprintln!("cloakpipe: anchor.failed error=ledger: {e}"),
            };
            // A stop message or a dropped sender ends the loop.
            while let Err(mpsc::RecvTimeoutError::Timeout) = stopped.recv_timeout(POLL) {
                report(sched.tick(Instant::now()));
            }
            report(sched.flush());
        });
        Ok(Self { stop, handle })
    }

    /// Stop: seal what is left, try to anchor it once, and wait for that.
    /// An epoch still unanchored is retried by the next run.
    pub fn finish(self) {
        let _ = self.stop.send(());
        let _ = self.handle.join();
    }
}
