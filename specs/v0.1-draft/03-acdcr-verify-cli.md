# `acdcr-verify` Offline Verification CLI Specification

**Document ID:** `ACDCR-SPEC-03`  
**Version:** `v0.1-draft+a2` *(Amended by [`RFC-0001`](../../rfcs/0001-jcs-resource-exhaustion-limits.md) and [`RFC-0002`](../../rfcs/0002-regular-file-symlink-policy-and-ndjson-ceiling.md))*  
**Status:** Normative Specification

---

## 1. Canonical CLI Name & Purpose

### `SPEC-CLI-001` — Canonical Executable Name & Arguments
The canonical offline verification CLI binary name is **`acdcr-verify`** (never `adcr-verify`).

Conformant CLI implementations **MUST** accept the following flags:

```text
acdcr-verify --bundle <DIR> --trust-store <FILE> [--anchor <FILE>] [--attestation <FILE>] [--json]
```

- `--bundle <DIR>` (**REQUIRED**): Path to an evidence bundle directory containing `manifest.jcs.json` and `events.jcs.ndjson`.
- `--trust-store <FILE>` (**REQUIRED**): Path to `trust_store.jcs.json`.
- `--anchor <FILE>` (**OPTIONAL**): Path to external `chain_head.jcs.json`. When omitted, defaults to `<DIR>/chain_head.jcs.json`.
- `--attestation <FILE>` (**OPTIONAL**): Path to `recovery_attestation.jcs.json`. When omitted, if `<DIR>/recovery_attestation.jcs.json` exists on disk, the verifier **MUST** still load and verify it automatically! If `--attestation <FILE>` is explicitly provided and does not exist, exit with code `2`.
- `--json` (**OPTIONAL**): Emits a deterministic Restricted-JCS verification summary object to `stdout`.

### `SPEC-CLI-002` — Strict Offline Execution
`acdcr-verify` **MUST** operate completely offline using only local filesystem inputs (`--bundle`, `--trust-store`, `--anchor`, `--attestation`). It **MUST NOT** perform DNS resolution, open network sockets, fetch remote keys/schemas, or contact a control plane.

---

## 2. Deterministic Verification Order & Precedence

### `SPEC-CLI-003` — Deterministic Evaluation Pipeline
To guarantee deterministic exit codes when a bundle contains faults, verifiers **MUST** execute checks in the following strict phase order, halting and returning the corresponding exit code upon the first failure encountered:

1. **Phase A — CLI Arguments, Symlink Rejection & Regular-File Validation (`Exit 2` / `Exit 14`):**
   - Validate required CLI arguments (`--bundle`, `--trust-store`).
   - Enforce **`SPEC-CLI-006`** on `--bundle` (must be a real non-symlink directory) and on `--trust-store`, `<bundle>/manifest.jcs.json`, `<bundle>/events.jcs.ndjson`, explicit `--attestation`, and `<bundle>/recovery_attestation.jcs.json` (when any filesystem entry exists at `<bundle>/recovery_attestation.jcs.json` via `lstat`): each **MUST** exist, **MUST NOT** be a symbolic link, and **MUST** be a regular file opened non-blockingly (`O_NOFOLLOW | O_NONBLOCK` + `fstat` `S_ISREG` on POSIX). Any violation returns **`2` (`CLI_USAGE_ERROR`)**.
   - Locate the chain-head anchor (`--anchor` if provided, else `<bundle>/chain_head.jcs.json`) and validate it under the exact same **`SPEC-CLI-006`** regular-file & no-symlink rules. If missing, unreadable, a symlink, or a non-regular file (directory, FIFO, socket, device), return **`14` (`ANCHOR_OR_ATTESTATION_MISMATCH`)**.
2. **Phase B — Restricted-JCS Parse, Resource Bounds & Wire-Canonical Verification (`Exit 10`):**
   - In order: `trust_store.jcs.json`, `manifest.jcs.json`, `events.jcs.ndjson` (bounded stream + line-by-line), `chain_head.jcs.json`, and `recovery_attestation.jcs.json` (if present), reading each file via a bounded `LIMIT + 1` byte reader (`SPEC-JCS-012`, `SPEC-JCS-017`). Note that Phase A checks existence/openability of all required files (including `chain_head.jcs.json`) before Phase B parses their contents.
   - Validate `SPEC-JCS-001` through `SPEC-JCS-017` (encoded byte bounds, UTF-8 without BOM, no lone surrogates, permitted types, no floats/exponents/`-0`/leading zeros, safe integer bounds `[-9007199254740991, +9007199254740991]`, decoded string/key byte length `<= 65,536`, NFC strings/keys, no duplicate keys, container depth `<= 64`, object members `<= 1,024`, array elements `<= 4,096`, total AST value nodes `<= 16,384`, iterative non-recursive traversal, no empty/CRLF lines in NDJSON, and exact byte-for-byte wire canonicality). Any failure returns **`10` (`JCS_CANONICALIZATION_ERROR`)**.
3. **Phase C — Schema, Type & Security Invariant Validation (`Exit 11`):**
   - Validate exact required/allowed fields, non-empty strings, hex string formats (`[0-9a-f]` of exact length 64 or 128), `spec_version == "acdcr-spec/v0.1-draft"`, `trust_store` uniqueness (`key_id` and `public_key_hex`) and `recovery_verifier` `off_host_sealed == true`.
   - Validate enum membership against the 6 defined `TrustDomain` names (on `trust_store`, `events`, and `anchor_trust_domain`) and the 10 defined `EventType` names. Note: an unrecognized domain/event string is `11`, whereas a valid `TrustDomain` string that is not authorized for a given `event_type` (`SPEC-SIG-004`) or not in the 3 authorized anchor domains (`SPEC-ANCHOR-001`) is evaluated in Phase E (`13`).
   - Note: empty `events.jcs.ndjson` (0 records) and negative or out-of-order `EvidenceRecord.seq` values (provided `seq` is a `SafeInt`) are evaluated in Phase D (`12`).
   - Validate all event payload invariants in `SPEC-CHAIN-006` (including tightening-only ML verdicts, monotonic containment transitions, requiring a preceding `"RECOVERY_ATTESTATION"` event while in `"TORN_DOWN"` before `"to_state": "RECOVERED"`, and prohibiting `"SHADOW_SINK_EXCHANGE"` prior to `"SNAPSHOTTED"`).
   - If `recovery_attestation` is present, validate all internal safety invariants in `SPEC-REC-001`: `baseline_created_seq >= -1`, `first_tainted_seq == null` or `baseline_created_seq < first_tainted_seq`, `write_summary.unknown == 0`, `write_summary.compensated == write_summary.must_compensate`, `prior_leases_revoked == true`, `new_run_lease_id != run_id`, and `gated_initial_actions_count >= 1`.
   - Any failure in Phase C returns **`11` (`SCHEMA_VALIDATION_ERROR`)**.
4. **Phase D — Sequence, Run-ID & Hash-Chain Verification (`Exit 12`):**
   - Verify `events.jcs.ndjson` has `>= 1` record, `record.run_id == manifest.run_id`, `seq == 0..N-1` strictly monotonic (rejecting negative, missing, duplicated, or reordered `seq`), genesis `prev_hash == "0"*64`, subsequent `prev_hash == prev.record_hash`, and `record.record_hash == compute_record_hash(unsigned_record)`. Any failure returns **`12` (`SEQUENCE_OR_CHAIN_ERROR`)**.
5. **Phase E — Trust-Domain Authorization & Ed25519 Signature Verification (`Exit 13`):**
   - Validate all public keys in `trust_store` are valid non-small-order Ed25519 points (`13` if invalid).
   - For every `EvidenceRecord`, verify `SPEC-SIG-004` (`event_type` -> required `trust_domain`), look up `signer_key_id` in `trust_store`, verify `key.trust_domain == record.trust_domain`, and verify strict Ed25519 signature (`SPEC-SIG-002`, `SPEC-CHAIN-005`).
   - For `chain_head.jcs.json`, verify `anchor_trust_domain` is in `{"policy_authority", "containment_controller", "recovery_verifier"}`, look up `signer_key_id`, verify `key.trust_domain == anchor_trust_domain`, and verify strict Ed25519 signature (`SPEC-ANCHOR-003`).
   - If `recovery_attestation` is present, look up `signer_key_id`, verify `key.trust_domain == "recovery_verifier"`, and verify strict Ed25519 signature (`SPEC-REC-001`).
   - Any failure in Phase E returns **`13` (`SIGNATURE_OR_DOMAIN_ERROR`)**.
6. **Phase F — External Anchor & Recovery Chain-Head Binding (`Exit 14`):**
   - Verify `SPEC-ANCHOR-002`: `anchor.bundle_id == manifest.bundle_id`, `anchor.run_id == manifest.run_id`, `anchor.head_seq == last_event.seq`, `anchor.head_record_hash == last_event.record_hash`, and `anchor.event_log_sha256 == SHA256(raw_events_bytes)`.
   - If `events.jcs.ndjson` transitions containment state to `"RECOVERED"`, an external `recovery_attestation` (`recovery_attestation.jcs.json` or `--attestation`) **MUST** be present (`14` if missing).
   - If `recovery_attestation` is present, verify cross-file bindings: `att.bundle_id == anchor.bundle_id`, `att.run_id == anchor.run_id`, `att.verified_head_seq == anchor.head_seq`, `att.verified_head_record_hash == anchor.head_record_hash`, and `att.baseline_created_seq < anchor.head_seq`.
   - Any binding mismatch in Phase F returns **`14` (`ANCHOR_OR_ATTESTATION_MISMATCH`)**.

---

## 3. Normative Exit Code Table

### `SPEC-CLI-004` — Exit Code Values
| Exit Code | Symbolic Code | Meaning |
| :---: | :--- | :--- |
| **`0`** | `VALID` | Complete bundle, Restricted-JCS canonicalization, hash chain, signatures, and anchor/attestation verified. |
| **`2`** | `CLI_USAGE_ERROR` | Invalid CLI arguments or unreadable required input path (`--bundle`, `--trust-store`, `manifest.jcs.json`, `events.jcs.ndjson`, or explicit `--attestation`). |
| **`10`** | `JCS_CANONICALIZATION_ERROR` | UTF-8/BOM violation, lone surrogate, float/exponent/`-0`/leading zero, integer outside safe bounds, non-NFC string/key, duplicate JSON key, CRLF/blank NDJSON line, or non-canonical wire formatting. |
| **`11`** | `SCHEMA_VALIDATION_ERROR` | Missing/unknown field, wrong JSON type, invalid hex format, `spec_version` mismatch, `trust_store` custody/uniqueness violation, tightening-only ML violation, non-monotonic state transition, pre-SNASHOTTED shadow-sink, or recovery safety invariant violation (`unknown > 0`, uncompensated writes, unrevoked leases, baseline postdating taint). |
| **`12`** | `SEQUENCE_OR_CHAIN_ERROR` | Empty event log, non-zero initial `seq`, sequence gap/duplicate/reorder, `run_id` record mismatch, genesis `prev_hash` error, broken `prev_hash` link, or `record_hash` mismatch. |
| **`13`** | `SIGNATURE_OR_DOMAIN_ERROR` | Invalid/small-order Ed25519 key, unknown `signer_key_id`, `trust_domain` mismatch or unauthorized `event_type`/anchor domain, non-canonical `S >= L`, or invalid Ed25519 signature. |
| **`14`** | `ANCHOR_OR_ATTESTATION_MISMATCH` | Missing anchor file, `bundle_id`/`run_id` anchor/attestation mismatch, `head_seq` mismatch (tail truncation / unanchored append), `head_record_hash` mismatch, or `event_log_sha256` mismatch. |

### `SPEC-CLI-005` — `--json` Output Contract
When `--json` is passed, `acdcr-verify` **MUST** write a single Restricted-JCS line terminated by `\n` to `stdout` containing at minimum:
- On `exit 0`: `{"bundle_id": string, "exit_code": 0, "head_record_hash": hex64, "head_seq": int, "recovery_verified": bool, "run_id": string, "status": "VALID"}`
- On `exit != 0`: `{"error_code": string, "exit_code": int, "reason": string, "status": "INVALID"}`

### `SPEC-CLI-006` — Regular-File Validation & Terminal Symlink Rejection
1. **No-Symlink Rule:** `--bundle <DIR>`, `--trust-store <FILE>`, `--anchor <FILE>`, `--attestation <FILE>`, and all bundle-internal artifact paths (`manifest.jcs.json`, `events.jcs.ndjson`, `chain_head.jcs.json`, `recovery_attestation.jcs.json`) **MUST** be inspected without following terminal symbolic links (`lstat` / `symlink_metadata`). Any symbolic link (including broken symlinks at `<bundle>/recovery_attestation.jcs.json`) **MUST** be rejected fail-closed in Phase A (`Exit 2`, or `Exit 14` for the anchor path).
2. **Regular-File Rule & Non-Blocking Open:** `--bundle <DIR>` **MUST** be a directory (`S_ISDIR`). All artifact inputs **MUST** be regular files (`S_ISREG`); directories, named pipes / FIFOs (`S_ISFIFO`), sockets (`S_ISSOCK`), character devices (`S_ISCHR`), and block devices (`S_ISBLK`) **MUST** be rejected in Phase A without blocking indefinitely. On POSIX platforms, implementations **MUST** open files with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and confirm `S_ISREG` via `fstat(fd)` on the opened descriptor prior to reading `LIMIT + 1` bytes.
