# Evidence Hash Chain, Trust Domains & External Chain-Head Anchor

**Document ID:** `ACDCR-SPEC-02`  
**Version:** `v0.1-draft`  
**Status:** Normative Specification

---

## 1. Bundle Composition

An ACDCR `v0.1-draft` evidence bundle directory contains:
1. `manifest.jcs.json` (**REQUIRED**) — Bundle identity metadata.
2. `events.jcs.ndjson` (**REQUIRED**) — Append-only hash-chained sequence of signed `EvidenceRecord` objects.
3. `chain_head.jcs.json` (**REQUIRED** unless supplied via `--anchor <path>`) — External signed chain-head anchor.
4. `recovery_attestation.jcs.json` (**OPTIONAL**, or supplied via `--attestation <path>`) — Independent Recovery Verifier attestation required whenever any record transitions containment to `RECOVERED` or when explicitly verified.

Trusted public keys are supplied out-of-band via `trust_store.jcs.json` (`--trust-store <path>`).

---

## 2. Cryptographic Primitives & Hex Encoding

### `SPEC-SIG-001` — Strictly Lowercase Hex Encoding
All hash digests and cryptographic key/signature fields in `v0.1-draft` **MUST** be encoded as lowercase hexadecimal ASCII strings (`[0-9a-f]` only; uppercase `[A-F]`, `0x` prefixes, or odd lengths **MUST** be rejected):
- `SHA-256` digests: exactly 64 hex characters (32 bytes).
- `Ed25519` public keys: exactly 64 hex characters (32 bytes).
- `Ed25519` signatures: exactly 128 hex characters (64 bytes).

### `SPEC-SIG-002` — Canonical Non-Malleable Ed25519 Verification
Signatures use pure **Ed25519** per `RFC 8032` Section 5.1.7. Verifiers **MUST** enforce strict (non-malleable) verification:
1. Signature scalar `S` **MUST** satisfy `0 <= S < L` (where `L = 2^252 + 27742317777372353535851937790883648493`); signatures with `S >= L` **MUST** be rejected.
2. Public keys and signature `R` encodings that are invalid curve points **MUST** be rejected, and small-order Torsion-8 public keys (`[8]A == O`) and `R` points (`[8]R == O`) **MUST** be rejected so key-substitution and trivial all-zero malleability cannot occur.
   *Implementation Security Warning:* Rust `ed25519-dalek` `VerifyingKey::verify_strict` combined with `VerifyingKey::is_weak()` enforces these checks, whereas OpenSSL / Python `cryptography` `Ed25519PublicKey.from_public_bytes` and `verify` do **not** validate unused keys at load time and **accept** Torsion-8 small-order public keys (`0100...00`) out-of-the-box; OpenSSL-backed verifiers **MUST** perform explicit `RFC 8032` §5.1.3 canonical point decompression and Torsion-8 small-order rejection on all `trust_store` keys and signature `R` points.

### `SPEC-SIG-003` — Trust Domain Separation & Custody Rules
Every key in `trust_store.jcs.json` belongs to exactly one `trust_domain` from the closed set:
- `"policy_authority"`
- `"broker_gateway"`
- `"os_supervisor"`
- `"detection_engine"`
- `"containment_controller"`
- `"recovery_verifier"`

Custody invariants enforced on `trust_store.jcs.json`:
1. `keys` **MUST** be a non-empty array of key objects, each containing exact fields `{"key_id": string, "off_host_sealed": boolean, "public_key_hex": hex64, "trust_domain": TrustDomain}`.
2. `key_id` values and `public_key_hex` values **MUST** be globally unique across the trust store (two distinct trust domains or key IDs **MUST NOT** share the same `public_key_hex`, enforcing independent custody per trust domain!).
3. Every key entry with `"trust_domain": "recovery_verifier"` **MUST** have `"off_host_sealed": true`. Any `"recovery_verifier"` key with `"off_host_sealed": false` **MUST** be rejected.

### `SPEC-SIG-004` — Event-Type to Trust-Domain Authorization Matrix
Each `EvidenceRecord` `event_type` **MUST** be signed by a key belonging to its exact authorized `trust_domain`:

| `event_type` | Required `trust_domain` |
| :--- | :--- |
| `"RUN_LEASE_ISSUED"` | `"policy_authority"` |
| `"CAPABILITY_CONTRACT_BOUND"` | `"policy_authority"` |
| `"PROMPT_ASSEMBLY_RECORDED"` | `"broker_gateway"` |
| `"BROKER_ACTION_EVALUATED"` | `"broker_gateway"` |
| `"OS_SUPERVISOR_OBSERVATION"` | `"os_supervisor"` |
| `"DETECTION_VERDICT"` | `"detection_engine"` |
| `"CONTAINMENT_STATE_TRANSITION"` | `"containment_controller"` |
| `"FORENSIC_SNAPSHOT_CAPTURED"` | `"os_supervisor"` |
| `"SHADOW_SINK_EXCHANGE"` | `"broker_gateway"` |
| `"RECOVERY_ATTESTATION"` | `"recovery_verifier"` |

Any event carrying an unrecognized `event_type`, mismatched `trust_domain` vs. its signing key, or a `trust_domain` not matching the table above **MUST** be rejected.

---

## 3. Schemas & Hash-Chain Rules

### `SPEC-CHAIN-001` — Strict Schema & Unknown-Field Rejection
All top-level objects (`Manifest`, `TrustStore`, `TrustKey`, `EvidenceRecord`, `ChainHeadAnchor`, `RecoveryAttestation`) **MUST** contain all required fields with exact types and **MUST NOT** contain undocumented/unknown fields. Strings serving as identifiers (`bundle_id`, `run_id`, `agent_id`, `key_id`, `signer_key_id`) **MUST** be non-empty (`len >= 1`). Timestamps (`*_unix_ms`) **MUST** be safe integers `>= 0`.

#### `manifest.jcs.json` Required Exact Fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"bundle_id"`: non-empty string
- `"run_id"`: non-empty string
- `"agent_id"`: non-empty string
- `"created_at_unix_ms"`: safe integer `>= 0`

#### `trust_store.jcs.json` Required Exact Fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"keys"`: non-empty array of `TrustKey` objects, each having exact fields:
  - `"key_id"`: non-empty string
  - `"trust_domain"`: `TrustDomain` string
  - `"public_key_hex"`: 64-char lowercase hex string
  - `"off_host_sealed"`: boolean

### `SPEC-CHAIN-002` — `EvidenceRecord` Structure & Monotonic Sequence
`events.jcs.ndjson` **MUST** contain at least one `EvidenceRecord`. Each `EvidenceRecord` has exact fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"run_id"`: non-empty string (**MUST** equal `manifest.run_id` on every record)
- `"seq"`: safe integer
- `"timestamp_unix_ms"`: safe integer `>= 0`
- `"trust_domain"`: `TrustDomain` string
- `"event_type"`: `EventType` string
- `"payload"`: JSON Object (Restricted-JCS Object)
- `"prev_hash"`: 64-char lowercase hex string
- `"record_hash"`: 64-char lowercase hex string
- `"signer_key_id"`: non-empty string
- `"signature"`: 128-char lowercase hex string

Sequence rules:
1. The first record in `events.jcs.ndjson` **MUST** have `"seq": 0`.
2. Every subsequent record at 0-based index `i` **MUST** have `"seq": i` (`prev_record.seq + 1`). Missing, duplicated, negative, or reordered sequence numbers **MUST** be rejected.

### `SPEC-CHAIN-003` — Genesis & Hash-Chain Linkage
1. For `"seq": 0`, `"prev_hash"` **MUST** equal 64 ASCII zeros:
   `"0000000000000000000000000000000000000000000000000000000000000000"`.
2. For `"seq" > 0`, `"prev_hash"` **MUST** equal the `"record_hash"` field of record `seq - 1`.

### `SPEC-CHAIN-004` — `record_hash` Computation
Let `unsigned_record` be a copy of the `EvidenceRecord` JSON object with `"record_hash"` and `"signature"` removed (retaining the 9 fields `"spec_version"`, `"run_id"`, `"seq"`, `"timestamp_unix_ms"`, `"trust_domain"`, `"event_type"`, `"payload"`, `"prev_hash"`, `"signer_key_id"`).

Serialize `unsigned_record` using Restricted-JCS (`ACDCR-SPEC-01`) to UTF-8 bytes `jcs_bytes`. Then:

```text
record_hash = hex_lower(SHA256(ASCII("ACDCR-RECORD-V1\x00") || jcs_bytes))
```

where `\x00` is a single `0x00` NUL byte (prefix length = 16 bytes) and `||` denotes byte concatenation. The record's `"record_hash"` field **MUST** equal this computed 64-character lowercase hex digest.

### `SPEC-CHAIN-005` — Event Domain-Separated Signature Verification
For each `EvidenceRecord`, look up `"signer_key_id"` in `trust_store.jcs.json`. Verify its `trust_domain` equals the record's `"trust_domain"`, then construct the exact signed message byte array:

```text
event_sig_msg = ASCII("ACDCR-EVENT-SIG-V1\x00")
                || UTF8(trust_domain)
                || BYTE(0x00)
                || ASCII(record_hash)
```

where `ASCII("ACDCR-EVENT-SIG-V1\x00")` is 19 bytes ending in `0x00`, `UTF8(trust_domain)` is the ASCII/UTF-8 bytes of the trust domain string, `BYTE(0x00)` is a single `0x00` separator byte, and `ASCII(record_hash)` is the 64-byte lowercase hex ASCII representation of the verified `record_hash`. The 64-byte Ed25519 signature decoded from `"signature"` **MUST** verify over `event_sig_msg` under the signer's Ed25519 public key.

### `SPEC-CHAIN-006` — Normative Payload Invariants (Detection, Containment & Shadow-Sink)
Verifiers **MUST** validate structured security invariants inside `"payload"` for the following event types:
1. **`"DETECTION_VERDICT"`:**
   - `"payload"` **MUST** include `"source_channel"` (`"deterministic"` or `"ml"`), `"verdict"` (`"BLOCK"`, `"HOLD"`, or `"ESCALATE"`), `"engine_version"` (non-empty string), `"ruleset_hash"` (64-char lowercase hex), and `"evaluated_through_seq"` (safe integer `0 <= evaluated_through_seq <= seq`).
   - **Tightening-Only ML Rule:** If `"source_channel" == "ml"`, `"verdict"` **MUST** equal `"ESCALATE"`. Any ML verdict attempting `"BLOCK"`, `"HOLD"`, `"CLEAR"`, `"ALLOW"`, or any other value **MUST** be rejected.
2. **`"CONTAINMENT_STATE_TRANSITION"`:**
   - `"payload"` **MUST** include `"from_state"` and `"to_state"` drawn from the ordered state lattice:
     `0: "INIT"`, `1: "RUNNING"`, `2: "HELD"`, `3: "FROZEN"`, `4: "SNAPSHOTTED"`, `5: "TORN_DOWN"`, `6: "RECOVERED"`.
   - **Monotonicity Rule:** `rank(to_state)` **MUST** be strictly greater than `rank(from_state)` (`rank(to_state) > rank(from_state)`), AND across successive `"CONTAINMENT_STATE_TRANSITION"` events in the same log, `from_state` of transition `k` **MUST** equal `to_state` of transition `k - 1` (with the first transition starting from `"INIT"` or `"RUNNING"`).
   - **Recovery Gate Rule:** A transition with `"to_state": "RECOVERED"` **MUST** be preceded in `events.jcs.ndjson` by a valid `"RECOVERY_ATTESTATION"` event signed by `"recovery_verifier"` while the current containment state is `"TORN_DOWN"`.
3. **`"SHADOW_SINK_EXCHANGE"`:**
   - Shadow-sink activity is permitted **only after** containment has reached at least `"SNAPSHOTTED"` (`rank >= 4`) and before `"RECOVERED"`. Any `"SHADOW_SINK_EXCHANGE"` event occurring before `"SNAPSHOTTED"` **MUST** be rejected.

---

## 4. External Signed Chain-Head Anchor (`chain_head.jcs.json`)

### `SPEC-ANCHOR-001` — Anchor Schema & Authorized Domains
`chain_head.jcs.json` has exact fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"bundle_id"`: non-empty string
- `"run_id"`: non-empty string
- `"head_seq"`: safe integer `>= 0`
- `"head_record_hash"`: 64-char lowercase hex string
- `"event_log_sha256"`: 64-char lowercase hex string
- `"anchored_at_unix_ms"`: safe integer `>= 0`
- `"anchor_trust_domain"`: string, **MUST** be one of `"containment_controller"`, `"policy_authority"`, or `"recovery_verifier"`
- `"signer_key_id"`: non-empty string referencing a key in `trust_store.jcs.json` whose `trust_domain == anchor_trust_domain`
- `"signature"`: 128-char lowercase hex string

### `SPEC-ANCHOR-002` — Tail-Truncation & Log Binding Verification
The verifier **MUST** enforce all of the following bindings against `manifest.jcs.json` and `events.jcs.ndjson`:
1. `anchor.bundle_id == manifest.bundle_id` and `anchor.run_id == manifest.run_id`.
2. `anchor.head_seq == last_event.seq` (preventing both tail truncation and unanchored trailing event injection).
3. `anchor.head_record_hash == last_event.record_hash`.
4. `anchor.event_log_sha256 == hex_lower(SHA256(raw_bytes(events.jcs.ndjson)))`.

### `SPEC-ANCHOR-003` — Anchor Signature Verification
Let `unsigned_anchor` be `chain_head.jcs.json` with `"signature"` removed (retaining the other 9 fields), serialized via Restricted-JCS to `anchor_jcs_bytes`. Construct:

```text
anchor_sig_msg = ASCII("ACDCR-ANCHOR-SIG-V1\x00")
                 || UTF8(anchor_trust_domain)
                 || BYTE(0x00)
                 || anchor_jcs_bytes
```

where `ASCII("ACDCR-ANCHOR-SIG-V1\x00")` is 20 bytes ending in `0x00`. `"signature"` **MUST** verify over `anchor_sig_msg` under the `signer_key_id` public key.

---

## 5. External Independent Recovery Attestation (`recovery_attestation.jcs.json`)

### `SPEC-REC-001` — Recovery Attestation Schema, Chain-Head Binding & Safety Invariants
When `--attestation <path>` is passed or `<bundle_dir>/recovery_attestation.jcs.json` exists, the file **MUST** be validated as a Restricted-JCS object with exact fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"bundle_id"`: non-empty string (**MUST** equal `anchor.bundle_id`)
- `"run_id"`: non-empty string (**MUST** equal `anchor.run_id`)
- `"verified_head_seq"`: safe integer (**MUST** equal `anchor.head_seq`)
- `"verified_head_record_hash"`: 64-char lowercase hex (**MUST** equal `anchor.head_record_hash`)
- `"restored_baseline_hash"`: 64-char lowercase hex
- `"baseline_created_seq"`: safe integer `>= -1` (`-1` denotes pre-run immutable image baseline; otherwise `0 <= baseline_created_seq < anchor.head_seq`)
- `"first_tainted_seq"`: safe integer `>= 0` or `null`
- `"write_summary"`: JSON Object with exact fields `{"must_compensate": safe_int >= 0, "compensated": safe_int >= 0, "safe_to_keep": safe_int >= 0, "unknown": safe_int >= 0}`
- `"prior_leases_revoked"`: boolean
- `"new_run_lease_id"`: non-empty string (**MUST NOT** equal `"run_id"`)
- `"gated_initial_actions_count"`: safe integer
- `"quarantined_input_hashes"`: array of 64-char lowercase hex strings
- `"attested_at_unix_ms"`: safe integer `>= 0`
- `"signer_key_id"`: non-empty string (**MUST** resolve in `trust_store` to `"trust_domain": "recovery_verifier"` with `"off_host_sealed": true`)
- `"signature"`: 128-char lowercase hex string

Mandatory Recovery Safety Checks:
1. **Pre-Taint Baseline Rule:** If `"first_tainted_seq"` is not `null`, `"baseline_created_seq"` **MUST** be strictly less than `"first_tainted_seq"` (`baseline_created_seq < first_tainted_seq`).
2. **Write Reconciliation Rule:** `"write_summary.unknown"` **MUST** equal `0`, and `"write_summary.compensated"` **MUST** equal `"write_summary.must_compensate"`.
3. **Revocation & Gated Re-Entry Rule:** `"prior_leases_revoked"` **MUST** be `true`, and `"gated_initial_actions_count"` **MUST** be `>= 1`.
4. **Signature Rule:** Let `unsigned_att` be `recovery_attestation.jcs.json` with `"signature"` removed, serialized via Restricted-JCS to `att_jcs_bytes`. `"signature"` **MUST** verify under the `"recovery_verifier"` key over:
   `ASCII("ACDCR-RECOVERY-SIG-V1\x00") || att_jcs_bytes` (prefix length = 22 bytes).
