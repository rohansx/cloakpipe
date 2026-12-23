# External anchoring

An evidence bundle proves its records were not edited *after it was
signed*. Anchoring proves *when* it was signed, with evidence from someone
other than the operator, so history cannot be rewritten or back-dated
undetectably.

CloakPipe anchors a **batch head** (a signed Merkle root over the bundle's
records) at two independent services:

| Anchor | What it proves | Default endpoint | Trust input for verification |
|---|---|---|---|
| RFC 3161 timestamp | A TSA signed the head's SHA-256 at `genTime` | `https://freetsa.org/tsr` | the TSA's root certificate (`--tsa-root`) |
| Sigstore Rekor (v1 API) | A public append-only log integrated the head at `integratedTime`, at a position covered by a signed tree head | `https://rekor.sigstore.dev` | the log's public key (`--rekor-key`) |

Receipts carry the complete raw evidence (the DER `TimeStampResp`, the Rekor
entry verbatim), so verification is entirely offline and never trusts the
bundle to say who the TSA or log is.

The older in-process receipt kinds (`tsa`, `log`: an Ed25519 stand-in TSA
and log whose public keys travel in the bundle) still verify as before. They
prove nothing about time to an outside party and should be treated as test
fixtures.

## Scheduled anchoring of the decision ledger

`cloakpipe mcp-proxy` anchors its own decision ledger
([ACTION_BOUNDARY.md](ACTION_BOUNDARY.md#the-decision-ledger)) on a
schedule, off the request path:

```bash
cloakpipe mcp-proxy --manifest release.yaml --upstream "…" \
  --anchor-every 500 --anchor-interval 10m \
  [--tsa URL] [--tsa-root PEM] [--no-tsa] [--rekor URL] [--rekor-key PEM] [--no-rekor]
```

- A background thread, with its own connection to the ledger database,
  seals the entries no epoch covers yet into the next **epoch** once N are
  waiting (`--anchor-every`) or the interval has passed with anything new
  (`--anchor-interval`: `30s`, `10m`, `1h`, `1d`). Either or both.
- Epoch `n` (`cloakpipe.epoch/v1`) covers seq `first_seq..last_seq`.
  Epoch 0 starts at seq 0 and each epoch starts right after the previous
  one. Its head records `entries_head` (the `entry_hash` of `last_seq`,
  which commits to every earlier entry through the chain), `prev_epoch`
  (the previous head's `epoch_hash`, 64 zeros for epoch 0), `sealed_at` and
  `signer`. `epoch_hash` is SHA-256 of `cloakpipe.epoch.v1`, a newline and
  the head without `epoch_hash`/`sig` as sorted-key JSON; `sig` is Ed25519
  over it by the gate signing key.
- The anchored artifact is the canonical JSON of the whole signed head. The
  TSA stamps its SHA-256; Rekor logs it as a `hashedrekord` signed
  (Ed25519ph) by the gate key. Each answer is verified offline, as above,
  before it is kept. Receipts are stored with the epoch in the ledger
  database.
- A failure prints `cloakpipe: anchor.failed epoch=<n> seq=<a>..<b>
  anchor=rfc3161|rekor error=…`. What did succeed is kept, and the missing
  anchor is retried after 30 seconds, and by the next run if the gate
  stops first. On exit the gate seals the tail and tries once more.
  Success prints `anchor.ok`.
- By default the gate uses freetsa.org and rekor.sigstore.dev with their
  roots and key built into `cloakpipe-verify` (`trust/`). `--tsa-root` /
  `--rekor-key` replace them, as for a private TSA or log. Anchoring flags
  need `--manifest` and the ledger (not `--no-ledger`), and are checked
  before the gate starts.

`cloakpipe ledger export --out audit-pack.tar` packs the entries with every
epoch and its receipts. `cloakpipe verify audit-pack.tar` and
`cloakpipe-verify pack audit-pack.tar` check them offline. On top of the
anchor checks above, they require that no entry and no `sealed_at` in an
epoch is later than that epoch's anchor time (plus `--clock-skew-secs`,
default 60), and they report missing epochs, uncovered seq ranges and
unanchored epochs as gaps.

### A witness

Anchors show that an epoch existed at a time. They do not show that it is
the only one: whoever holds the gate key can rewrite the ledger and anchor
the new version as well. A **witness** is another party that keeps one
digest per epoch and countersigns it. It signs the same epoch again as
before, and refuses any other in its place.

```bash
cloakpipe mcp-proxy --manifest release.yaml --upstream "…" \
  --witness https://api.example.com/v1/gates/<gate id> \
  --webhook-secret-file ~/.cloakpipe/webhook.secret
```

- The gate posts each sealed epoch to `<URL>/witness`, signed like its
  webhooks ([EVENTS.md](EVENTS.md)) with the same secret. The request
  (`cloakpipe.witness-request/v1`) holds the signed epoch head as exported, the
  gate's public key, and the epoch's number, digests and number of entries. The
  head's signature shows the witness that the sender holds the ledger key. No
  tool, argument or decision is sent.
- Epochs signed by an earlier gate key are not sent: the ledger does not have
  that key's public part. The gate logs `witness.skipped` once, and they stay
  without a countersignature. Rotate the gate key after the last
  epoch is witnessed: stop the gate, and check for its `witness.ok`.
- `--witness` alone seals an epoch every 10 minutes and on exit, and uses no
  TSA or Rekor. With `--anchor-every` or `--anchor-interval` the epochs are
  anchored too, as above. Epochs sealed before the flag was set are sent as
  well.
- The countersignature is stored with the epoch and exported with it. The
  gate checks that it is about this epoch, and with `--witness-key FILE`
  (the witness's published keys, below) that it is signed by the witness. Pass
  it: without the key a bad signature is stored, and noticed only by the
  auditor. A restart with the key asks again for the ones that do not verify.
- Redirects are not followed.
- This runs on the anchoring thread. A witness that is slow or down never
  delays or changes a decision. The gate logs `witness.failed`, raises no
  event, and asks again after 30 seconds, then after twice as long each time up
  to an hour, and by later runs. An outage holds up the epochs after it. An
  epoch the witness calls invalid (HTTP 422) waits alone, and later ones go
  ahead. A server that answers 404 does not witness:
  the gate says so once and stops asking until it is restarted.
- **`ERROR: witness.conflict`** (HTTP 409 with `"error": "witness_conflict"`;
  any other 409 is retried like an outage) means the witness has
  countersigned a different history of this ledger. The ledger was rewritten
  or restored from an old copy, or another gate uses its key. The gate keeps
  deciding. It raises an `anchor.failed` event with reason
  `witness_conflict`, and records the refusal for good: every
  export carries it, whatever its `--since` / `--until`, and `cloakpipe
  verify` fails.

The auditor takes the witness's public keys from the witness, not from the
operator:

```bash
curl -fsS https://api.example.com/.well-known/cloakpipe-witness.json -o witness.json
cloakpipe verify audit-pack.tar --key <gate public key> --witness-key witness.json
# witnessed: 41/42 epochs, not epoch 41
```

`--witness-key` takes that list or a `release keygen` key file, and can be
repeated. A countersignature that does not verify, or is about something
else or another ledger key, fails. An epoch without one is listed, and fails with
`--require-witness`. So do entries after the last epoch, listed as
`unanchored`: they are not witnessed yet, and could have been rewritten. Stop
the gate, or wait for the next epoch, before such an export. A pack cannot
show entries that were cut off its end: compare its last epoch with the last
one the witness has.

A countersignature is not an anchor. An epoch with a valid one and no RFC
3161 or Rekor anchor is listed as `not anchored: epoch <n> (witnessed
only)`, and fails with `--require-anchors`. Without `--witness-key`,
countersignatures are counted and not checked, and such an epoch is a gap.

In the pack, `anchors/epoch-<n>.json` gains `witness`, a DSSE envelope, and
`pack.json` gains `witness_conflicts`, a list of `{"epoch", "refused_at"}`,
when there are any. The envelope's payload is:

```json
{ "type": "cloakpipe.witness/v1", "ledger_key_id": "ed25519:<16 hex>",
  "ledger_public_key": "<64 hex, the gate's public key>", "epoch": 12,
  "epoch_digest": "sha256:<epoch_hash>", "prev_epoch_digest": "sha256:<prev_epoch>, null for epoch 0",
  "entries": 512, "witnessed_at": "<RFC 3339>" }
```

## Producing an anchored bundle

```bash
# 1. Export a bundle (any exporter; for a demo, the fixture exporter writes
#    the operator key too).
cargo run -p cloakpipe-ledger --bin ledger-export-fixture -- bundle.json --key-out key.json

# 2. Trust inputs. Verify fingerprints out of band.
curl -sS https://freetsa.org/files/cacert.pem -o freetsa-root.pem
curl -sS https://rekor.sigstore.dev/api/v1/log/publicKey -o rekor.pub

# 3. Seal and anchor.
cloakpipe anchor bundle.json --key key.json \
  --tsa-root freetsa-root.pem --rekor-key rekor.pub --out anchored.json
```

`cloakpipe anchor`:

1. checks `--key` is the key that signed the bundle's manifest;
2. builds one batch head over all records (Merkle root of the record hashes,
   signed by the operator key) and a Merkle inclusion proof per record. The
   head's `signed_time` is now minus `--clock-skew-secs` (default 60), but
   never before the newest record: a claim earlier than the real seal is
   harmless, while a host clock running ahead of the TSA's or Rekor's would
   otherwise make the honest seal look later than its own anchor (and fail
   as back-dating);
3. sends `SHA-256(head JSON)` to the TSA in a DER `TimeStampReq` with a fresh
   128-bit nonce and `certReq = TRUE`;
4. submits a `hashedrekord` entry to Rekor: the artifact is the head JSON,
   hashed SHA-512 and signed **Ed25519ph** by the operator key (Rekor only
   accepts Ed25519 over a SHA-512 prehash), with the key as PKIX PEM. A 409
   (entry exists) is resolved by fetching the existing entry;
5. verifies both answers offline (below) and refuses to continue otherwise;
6. attaches the receipts, re-signs the manifest (refs
   `rfc3161:<batch>:<nonce>`, `rekor:<batch>:<uuid>`), re-verifies the whole
   bundle as an auditor would, and only then writes `--out`.

Options: `--tsa-url` (DigiCert: `http://timestamp.digicert.com` with root
*DigiCert Trusted Root G4*), `--rekor-url`, `--no-tsa`, `--no-rekor`,
`--batch-id`, `--timeout-secs`, `--clock-skew-secs`. Each enabled anchor requires its trust input.
Exit codes: 0 anchored, 1 refused / anchor failed (nothing written), 2 usage
or I/O.

Replies are capped at 1 MiB (a declared or streamed body over the cap is
refused before verification) and redirects are never followed: a 3xx from
`--tsa-url` / `--rekor-url` is an error, so a reply cannot silently move off
the configured endpoint.

Each Rekor submission is **public and permanent**. It contains a hash of the
head, a signature and the operator's public key; no record content.

## Verifying

```bash
cloakpipe-verify anchors anchored.json --tsa-root freetsa-root.pem --rekor-key rekor.pub
cloakpipe-verify all     anchored.json --tsa-root freetsa-root.pem --rekor-key rekor.pub [--trust-key ID=HEX]
```

Fail-closed rules:

- A bundle carrying `rfc3161` (`rekor`) receipts **fails** without
  `--tsa-root` (`--rekor-key`). Missing trust is never a skip.
- Supplying a trust input means "this bundle must be anchored there": every
  batch head needs a verified receipt of that kind, every record must lie in
  a batch head with a valid inclusion proof. An unanchored bundle fails.
- **Back-dating**: no record `ts` and no head `signed_time` may be later than
  the anchored time (`genTime` / `integratedTime`, compared in whole
  seconds, with no tolerance; TSTInfo `accuracy` is not applied). A record
  claimed after its anchor was written after the fact. Clock skew is
  absorbed on the producing side (`--clock-skew-secs`), never by the
  verifier; records stamped by a clock ahead of the TSA's fail, since they
  are indistinguishable from back-dated ones.
- **Batch structure**: batch ids are unique and head ranges are non-empty
  and disjoint, so each record is covered by exactly one head and a second
  head cannot reuse an anchored head's id.
- `all` runs these checks whenever a trust input is given or the bundle
  carries receipts, whatever its `format_version`: lowering the version does
  not switch them off.
- A receipt whose subject is not the SHA-256 of the head as it appears in the
  bundle fails (a changed head is not covered by its anchor).

### RFC 3161 checks

1. `PKIStatus` granted (0) or grantedWithMods (1), token present.
2. CMS `SignedData` over `id-ct-TSTInfo`, exactly one `SignerInfo`, signed
   attributes present.
3. `contentType` = `id-ct-TSTInfo`; `messageDigest` = digest of the TSTInfo;
   ESS `signingCertificate` (SHA-1) / `signingCertificateV2` (default
   SHA-256), when present, match the signer certificate: its hash and, when
   `issuerSerial` is given, its serial and its issuer (as a directory name).
4. Signature over the DER signed attributes: RSA PKCS#1 v1.5 (>= 2048 bits)
   or ECDSA P-256 / P-384, with SHA-256/384/512. Anything else (RSA-PSS,
   SHA-1 signatures, other curves) is rejected.
5. TSTInfo version 1, SHA-256 message imprint equal to the head hash, nonce
   equal to the request nonce.
6. Signer certificate: critical extended key usage of exactly
   `id-kp-timeStamping`; key usage (if present) allows signing.
7. Path from the signer, through certificates carried in the token, to a
   `--tsa-root` certificate: every signature checks; every issuer, **the
   `--tsa-root` certificate included**, is a CA (`basicConstraints CA:TRUE`)
   within its path length, may sign certificates (`keyCertSign` if key usage
   is present) and, if it restricts its extended key usage, allows
   `timeStamping` (or any purpose); every certificate (root included) is
   valid **at `genTime`**; and no certificate on the path, root included,
   has a critical extension the verifier does not understand. Pinning a
   non-CA certificate as `--tsa-root` therefore does not make it an issuer.
   The one exception is pinning the TSA's own signer certificate, which is
   trusted directly (it still needs the timeStamping EKU of step 6).
   Certificates in the token are never trusted as roots.

No revocation (CRL/OCSP) checking is done: that needs the network. Pin a
specific root and re-check revocation out of band if you need it.

### Rekor checks

1. `logID` = SHA-256 of the supplied key's DER SubjectPublicKeyInfo.
2. SignedEntryTimestamp: ECDSA P-256 / SHA-256 by the log key over
   `{"body":…,"integratedTime":…,"logID":…,"logIndex":…}` (canonical JSON).
3. Body: `hashedrekord` 0.0.1, `sha512` = SHA-512 of the head JSON, public
   key = the head signer's Ed25519 key from `signer_public_keys`, and a valid
   Ed25519ph signature over the head JSON.
4. Entry UUID ends with the RFC 6962 leaf hash `SHA-256(0x00 || body)`.
5. RFC 6962 inclusion proof from that leaf to `rootHash` at `treeSize`
   (RFC 9162 §2.1.3.2).
6. The checkpoint (signed note) carried with the proof is signed by the log
   key (key hint = first 4 bytes of the log ID) and names the same tree size
   and root.

Consistency between checkpoints (that the log did not fork) is not checked
offline; a monitor or witness does that.

## Wire format

```json
{ "kind": "rfc3161", "batch_id": "…", "subject_hash": "<hex sha256 of head JSON>",
  "tsa_url": "https://freetsa.org/tsr", "nonce": "<hex>", "tsr": "<base64 DER TimeStampResp>" }
{ "kind": "rekor", "batch_id": "…", "subject_hash": "<hex>",
  "rekor_url": "https://rekor.sigstore.dev", "entry_uuid": "<hex>",
  "entry": { "body": "…", "integratedTime": 0, "logID": "…", "logIndex": 0,
             "verification": { "signedEntryTimestamp": "…", "inclusionProof": { … } } } }
```

`tsa_url` / `rekor_url` are informational; verification never fetches them.

## Trust inputs used by the tests

Committed in `crates/cloakpipe-verify/tests/fixtures/anchoring/` (see its
README for SHA-256 fingerprints):

- `freetsa-root.pem` — freetsa.org root CA (RSA-4096; the TSA signs with
  ECDSA P-384 / SHA-512).
- `digicert-trusted-root-g4.pem` — DigiCert Trusted Root G4 (RSA chain via
  an intermediate).
- `rekor.pub` — rekor.sigstore.dev, log ID
  `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`.

## Tests

Epoch anchoring is tested end to end without the network against local
stand-ins (`cloakpipe-anchor`'s `testkit` feature, tests only): `MockTsa`,
a CMS-signed RFC 3161 TSA under a pinned self-signed timeStamping
certificate, and `MockRekor`, an RFC 6962 log with signed entry timestamps
and checkpoints. Their answers pass the same verifier checks as the
recorded real ones (`cloakpipe-verify/tests/testkit_anchors.rs`), and they
can fail or skew their clock on demand (`cloakpipe-ledger/tests/epochs.rs`,
`cloakpipe-verify/tests/gate_pack.rs`,
`cloakpipe-cli/tests/ledger_export_cli.rs`).

- Offline (every CI run): recorded real responses from freetsa.org, DigiCert
  and rekor.sigstore.dev, captured with `tools/capture_anchor_fixtures.sh`
  (OpenSSL 3 + curl, independent of CloakPipe's own clients). They cover
  success, wrong roots/keys, byte flips in the token, certificates, proof,
  checkpoint and body, missing trust inputs, uncovered heads and records, and
  back-dating. The clients are tested against a local server replaying the
  recordings; the Rekor request we build is byte-identical to the body Rekor
  stored for the OpenSSL submission.
- Live (`CLOAKPIPE_LIVE_ANCHOR=1`, the `live-anchor` CI job on pushes):
  `cargo test -p cloakpipe-anchor --test live` anchors fresh heads at all
  three services and checks the served Rekor key still matches the committed
  one; the job then runs `ledger-export-fixture` → `cloakpipe anchor` →
  `cloakpipe-verify all` end to end.

To re-record after changing the deterministic test heads:

```bash
cargo test -p cloakpipe-verify --test anchoring_fixtures -- --ignored write_heads
OPENSSL=/path/to/openssl3 tools/capture_anchor_fixtures.sh
```

## Dependencies

Verification uses the RustCrypto 0.7-generation stack (`der`, `spki`,
`x509-cert` 0.2, `cms` 0.2, `rsa` 0.9, `p256`/`p384` 0.13, `sha1`/`sha2`
0.10), the newest set with stable releases of every crate (`cms` 0.3 and
`rsa` 0.10 are pre-releases). `rsa` 0.9 carries RUSTSEC-2023-0071 (a timing
side channel in *private-key* operations); only public-key verification is
used here.
