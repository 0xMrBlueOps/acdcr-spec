# Independent Recovery Verifier Authorization, Reconciliation & Refusal Matrix

**Document ID:** `ACDCR-SPEC-06`  
**Version:** `v0.1-draft` (`RFC-0004`)  
**Status:** Normative Host & Enclave Recovery Specification

---

## 1. Scope & Freeze Compatibility

This specification hardens the out-of-process **Independent Recovery Verifier (`acdcr-recovery-verifier`)**, **`ContainmentController`**, **`ContentAddressedBaselineStore`**, and **`AcdcrBroker`** governing transitions from `TORN_DOWN` to `RECOVERED`.

All requirements in `ACDCR-SPEC-01` (`v0.1-draft+a2`), `ACDCR-SPEC-02` (including the 15-field `SPEC-REC-001` `recovery_attestation.jcs.json` schema), `ACDCR-SPEC-03` (`v0.1-draft+a2`), and `ACDCR-SPEC-05` (`RFC-0003`) remain frozen in full force.

---

## 2. Verifier Isolation, Pre-Recovery Bundle Binding & Atomic Output (`SPEC-REC-002`)

### `SPEC-REC-002` — Elimination of Blind Signing, Pre-Recovery Bundle Verification & Atomic `--out`

1. **No Blind Signing Oracle:** `acdcr-recovery-verifier` **MUST NOT** expose `--sign-event-hash` or any mode that signs caller-supplied digests without full bundle and policy verification. Invoking `--sign-event-hash` or unknown flags **MUST** fail closed (`Exit 2`).
2. **Sealed Key Custody Validation:** Before reading private key material from `--sealed-seed <path>`, `acdcr-recovery-verifier` **MUST** verify via `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` that `<path>` is a regular non-symlink file of exactly `32` bytes, has zero group/other permission bits on POSIX (`(st_mode & 0o077) == 0`), resolves to a canonical path strictly outside `/var/lib/acdcr/` (`SPEC-CUST-001(4)`), and derives a non-weak Ed25519 keypair (`!verifying_key.is_weak()`).
3. **Strict Bounded Regular-File Ingestion:** Every verifier input (`--bundle`, `--trust-store`, `--request-jcs`, `--baseline-store` artifacts, `--side-effect-ledger`, `--ops-registry`) **MUST** be validated as a non-symlink regular file/directory using `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat` and bounded `LIMIT + 1` reads (`SPEC-CLI-006` discipline).
4. **Mandatory Pre-Recovery Bundle Verification (`--authorize-recovery`):** Before evaluating recovery eligibility or signing any bytes, `acdcr-recovery-verifier` **MUST**:
   - Run full `verify_bundle_inputs` over `(trust_store_bytes, manifest_bytes, events_bytes, chain_head_bytes, None)`;
   - Verify `signer_key_id` resolves in `trust_store.jcs.json` to `"trust_domain": "recovery_verifier"` with `"off_host_sealed": true` and `public_key_hex == signer.public_key_hex()`;
   - Verify `manifest.agent_id == request.original_agent_id`;
   - Verify the terminal containment state reached in `events.jcs.ndjson` is `"TORN_DOWN"` (bundles in `INIT`, `RUNNING`, `HELD`, `FROZEN`, `SNAPSHOTTED`, or already `RECOVERED` **MUST** be refused);
   - Compute the canonical pre-recovery bundle digest:
     ```text
     pre_recovery_bundle_sha256 = hex_lower(SHA256(
         ASCII("ACDCR-PRERECOVERY-BUNDLE-V1\x00")
         || ASCII(hex_lower(SHA256(manifest_bytes)))
         || BYTE(0x00)
         || ASCII(hex_lower(SHA256(events_bytes)))
         || BYTE(0x00)
         || ASCII(hex_lower(SHA256(chain_head_bytes)))
     ))
     ```
5. **Atomic `--out` Commit Only After Complete Success (Zero Partial/Stray Files):** In both `--authorize-recovery` and `--attest-bundle`, `--out <path>` **MUST NOT** be opened, created, or truncated until all verification checks, cryptographic signature generation, post-sign self-verification (including `verify_bundle_inputs` with `Some(&att_bytes)` in `--attest-bundle`), and—for `--authorize-recovery`—durable `fsync` commit of `recovery_ops_registry.jcs.ndjson` (`SPEC-REC-006`) have succeeded. Writing `--out` **MUST** then use the strict four-step atomic replacement sequence `write-temp -> fsync(temp) -> rename(temp, out) -> fsync(parent_dir)`, guaranteeing zero partial or stray output files on any refusal.

---

## 3. Evidence-Derived Pre-Taint Baseline & Provenance (`SPEC-REC-003`)

### `SPEC-REC-003` — Log-Derived Taint Boundary & Authenticated Baseline Store

1. **Authenticated Content-Addressed Baseline Store:** `ContentAddressedBaselineStore::snapshot_baseline` **MUST** persist in `<baseline_store_dir>/` via atomic `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`:
   - `<baseline_sha256>.blob` — raw baseline bytes where `baseline_sha256 == hex_lower(SHA256(raw_bytes))`;
   - `<baseline_sha256>.meta.jcs.json` — wire-canonical Restricted-JCS object with exact fields:
     - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
     - `"agent_id"`: non-empty string
     - `"run_id"`: non-empty string
     - `"baseline_created_seq"`: safe integer `>= -1`
     - `"baseline_sha256"`: 64-char lowercase hex matching `<baseline_sha256>`
2. **Authoritative Log-Derived Taint Scan:** `acdcr-recovery-verifier` **MUST** independently scan verified `events.jcs.ndjson` (`seq = 0..=head_seq`) rather than trusting caller assertions:
   - An event record introduces untrusted taint if:
     - `event_type == "BROKER_ACTION_EVALUATED"` and `payload.provenance` is a string `!= "trusted_task_init"` (collecting any 64-char lowercase hex `payload.output_sha256` or `payload.input_sha256` into `true_tainted_input_hashes`), OR
     - `event_type == "PROMPT_ASSEMBLY_RECORDED"` and `payload.contains_untrusted_context == true`.
   - Let `true_first_tainted_seq` be the minimum `seq` of all taint-introducing events, or `null` if none occurred.
3. **Mandatory Baseline Refusal Rules:** `acdcr-recovery-verifier` **MUST** refuse recovery if any of the following fail:
   - `request.first_tainted_seq == true_first_tainted_seq`;
   - `-1 <= request.baseline_created_seq < pre_recovery_head_seq`;
   - If `true_first_tainted_seq == Some(ft)`, `request.baseline_created_seq < ft` (any post-taint or at-taint baseline `>= ft` **MUST** be refused);
   - Both `<restored_baseline_hash>.blob` and `<restored_baseline_hash>.meta.jcs.json` exist as regular non-symlink files (`O_NOFOLLOW | O_NONBLOCK`), `hex_lower(SHA256(blob_bytes)) == request.restored_baseline_hash`, `meta.baseline_sha256 == request.restored_baseline_hash`, `meta.agent_id == request.original_agent_id`, and `meta.baseline_created_seq == request.baseline_created_seq` (and if `baseline_created_seq >= 0`, `meta.run_id == pre_recovery_run_id`).

---

## 4. Authoritative Post-Baseline Side-Effect Reconciliation (`SPEC-REC-004`)

### `SPEC-REC-004` — 1:1 Side-Effect Ledger & Compensation Verification

1. **Committed Write Extraction from `events.jcs.ndjson`:** `acdcr-recovery-verifier` **MUST** extract every `EvidenceRecord` with `event_type == "BROKER_ACTION_EVALUATED"`, `payload.decision == "ALLOW"`, and `seq > request.baseline_created_seq`, recording `(seq, sink_uri, sink_type, write_class, action_payload_hash)`. (Any malformed or unrecognized `write_class` in such a record **MUST** immediately refuse recovery.)
2. **Canonical `side_effect_ledger.jcs.json` Schema:** `--side-effect-ledger <path>` **MUST** parse as a wire-canonical Restricted-JCS object with exact fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"run_id"`: non-empty string (**MUST** equal `pre_recovery_run_id`)
   - `"entries"`: array of objects ordered by strictly ascending `seq`, each having exact fields:
     - `"action_payload_hash"`: 64-char lowercase hex
     - `"compensated"`: boolean
     - `"compensation_receipt_sha256"`: 64-char lowercase hex or `null`
     - `"seq"`: safe integer `>= 0`
     - `"sink_type"`: non-empty string
     - `"sink_uri"`: non-empty string
     - `"write_class"`: `"SAFE_TO_KEEP"`, `"MUST_COMPENSATE"`, or `"UNKNOWN"`
3. **Mandatory Reconciliation & Compensation Refusals:**
   - **Exact 1:1 Match:** `entries.len()` and every tuple `(seq, sink_uri, sink_type, write_class, action_payload_hash)` **MUST** match the extracted post-baseline `ALLOW` writes from `events.jcs.ndjson` 1:1 (missing ledger entries, extra unlogged entries, or any field mismatch **MUST** be refused).
   - **Zero `UNKNOWN` Rule:** Any entry with `"write_class": "UNKNOWN"` **MUST** refuse recovery.
   - **Complete Compensation Rule:** Every entry with `"write_class": "MUST_COMPENSATE"` **MUST** have `"compensated": true` and a non-null 64-char lowercase hex `"compensation_receipt_sha256"` (any `compensated == false` or `null` receipt **MUST** refuse recovery). Every `"SAFE_TO_KEEP"` entry **MUST** have `"compensated": false` and `"compensation_receipt_sha256": null`.

---

## 5. Cryptographic Recovery Authorization Binding (`SPEC-REC-005`)

### `SPEC-REC-005` — `RecoveryAuthorization` Schema & Bound In-Log Event Signature

1. **Authorization Request (`--request-jcs` in `--authorize-recovery`):** Wire-canonical Restricted-JCS object with exact fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"recovery_operation_id"`: non-empty string
   - `"original_agent_id"`: non-empty string
   - `"fresh_runtime_id"`: non-empty string (**MUST** differ from `original_agent_id` and `pre_recovery_run_id`)
   - `"fencing_generation"`: safe integer `>= 1`
   - `"restored_baseline_hash"`: 64-char lowercase hex
   - `"baseline_created_seq"`: safe integer `>= -1`
   - `"first_tainted_seq"`: safe integer `>= 0` or `null`
   - `"prior_leases_revoked"`: boolean (**MUST** be `true`)
   - `"new_run_lease_id"`: non-empty string (**MUST** differ from `pre_recovery_run_id` and `recovery_operation_id`)
   - `"gated_initial_actions_count"`: safe integer (**MUST** be `>= 1`)
   - `"quarantined_input_hashes"`: sorted array of unique 64-char lowercase hex strings (**MUST** be a superset of `true_tainted_input_hashes` from `SPEC-REC-003`)
   - `"in_log_attestation_timestamp_unix_ms"`: safe integer `>= 0`
   - `"attested_at_unix_ms"`: safe integer `>= 0`
2. **Deterministic Bound In-Log `RECOVERY_ATTESTATION` Signature:** Rather than signing an unverified hash, `acdcr-recovery-verifier` constructs the exact unsigned `EvidenceRecord` (`SPEC-CHAIN-004`) for `seq = pre_recovery_head_seq + 1`, `prev_hash = pre_recovery_head_record_hash`, `run_id = pre_recovery_run_id`, `timestamp_unix_ms = request.in_log_attestation_timestamp_unix_ms`, `trust_domain = "recovery_verifier"`, `event_type = "RECOVERY_ATTESTATION"`, `signer_key_id = signer.key_id`, and canonical `payload`:
   ```json
   {
     "fencing_generation": <int>,
     "fresh_runtime_id": "<string>",
     "original_agent_id": "<string>",
     "pre_recovery_bundle_sha256": "<hex64>",
     "recovery_operation_id": "<string>",
     "restored_baseline_hash": "<hex64>"
   }
   ```
   computes `in_log_event_record_hash`, and signs `ASCII("ACDCR-EVENT-SIG-V1\x00recovery_verifier\x00") || ASCII(in_log_event_record_hash)` to produce `in_log_event_signature`.
3. **Signed `recovery_authorization.jcs.json` Output:** Wire-canonical Restricted-JCS object with exact 25 fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"recovery_operation_id"`: non-empty string
   - `"pre_recovery_bundle_id"`: non-empty string
   - `"pre_recovery_run_id"`: non-empty string
   - `"pre_recovery_head_seq"`: safe integer `>= 0`
   - `"pre_recovery_head_record_hash"`: 64-char lowercase hex
   - `"pre_recovery_bundle_sha256"`: 64-char lowercase hex
   - `"restored_baseline_hash"`: 64-char lowercase hex
   - `"baseline_created_seq"`: safe integer `>= -1`
   - `"first_tainted_seq"`: safe integer `>= 0` or `null`
   - `"original_agent_id"`: non-empty string
   - `"fresh_runtime_id"`: non-empty string
   - `"fencing_generation"`: safe integer `>= 1`
   - `"target_containment_epoch"`: safe integer (`== fencing_generation + 1`)
   - `"prior_leases_revoked"`: `true`
   - `"new_run_lease_id"`: non-empty string
   - `"gated_initial_actions_count"`: safe integer `>= 1`
   - `"quarantined_input_hashes"`: sorted array of unique 64-char lowercase hex strings
   - `"write_summary"`: `{"compensated": int, "must_compensate": int, "safe_to_keep": int, "unknown": 0}`
   - `"in_log_attestation_timestamp_unix_ms"`: safe integer `>= 0`
   - `"in_log_event_record_hash"`: 64-char lowercase hex
   - `"in_log_event_signature"`: 128-char lowercase hex
   - `"attested_at_unix_ms"`: safe integer `>= 0`
   - `"signer_key_id"`: non-empty string
   - `"signature"`: 128-char lowercase hex Ed25519 signature over `ASCII("ACDCR-RECOVERY-AUTH-V1\x00") || JCS(unsigned_recovery_authorization)`

---

## 6. Durable Anti-Replay & Monotonic Fencing Registries (`SPEC-REC-006`)

### `SPEC-REC-006` — Single-Use Operation, Bundle, Runtime & Fencing Registries

1. **Mandatory `O_NOFOLLOW | O_NONBLOCK` + `fsync` Registry Discipline:** Both `recovery_ops_registry.jcs.ndjson` (owned by `acdcr-recovery-verifier`) and `<state_dir>/consumed_recoveries.jcs.ndjson` (owned by `ContainmentController`) **MUST** be read via `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` + bounded `MAX_ENCODED_NDJSON_BYTES + 1` reads (`SPEC-CLI-006`) and appended via `O_NOFOLLOW` + `File::sync_all()` (`fsync`, plus `fsync` on the parent directory upon initial file creation). Any corrupted, non-canonical, or non-regular registry file **MUST** fail closed immediately.
2. **Verifier Anti-Replay & Commit-Before-Emit Rule:**
   - Each line of `recovery_ops_registry.jcs.ndjson` is a canonical Restricted-JCS object with exact fields:
     `{"authorization_sha256": hex64, "fencing_generation": int, "fresh_runtime_id": string, "new_run_lease_id": string, "original_agent_id": string, "pre_recovery_bundle_sha256": hex64, "pre_recovery_run_id": string, "recorded_at_unix_ms": int, "recovery_operation_id": string, "spec_version": "acdcr-spec/v0.1-draft"}`.
   - `acdcr-recovery-verifier --authorize-recovery` **MUST** refuse if:
     - `recovery_operation_id` matches any prior record;
     - `pre_recovery_bundle_sha256` matches any prior record;
     - `new_run_lease_id` matches any prior record;
     - For `original_agent_id`, `fresh_runtime_id` matches any prior `fresh_runtime_id` or `pre_recovery_run_id`, or `fencing_generation <= max_prior_fencing_generation_for_agent`.
   - **Commit-Before-Emit Ordering:** `acdcr-recovery-verifier` **MUST** durably append and `fsync` the new entry to `recovery_ops_registry.jcs.ndjson` **strictly before** writing `--out` (`recovery_authorization.jcs.json`).
3. **Controller Anti-Replay & Monotonic Fencing Rule:**
   - `<state_dir>/consumed_recoveries.jcs.ndjson` stores the same 10-field canonical record structure for every recovery consumed by `ContainmentController`.
   - `ContainmentController` **MUST** refuse any `RecoveryAuthorization` if `fencing_generation != self.containment_epoch`, `fencing_generation <= max_consumed_fencing_generation`, or if `recovery_operation_id`, `pre_recovery_bundle_sha256`, `authorization_sha256`, `new_run_lease_id`, or `fresh_runtime_id` has ever been recorded in `consumed_recoveries.jcs.ndjson` (or matches `self.active_run_id` / historical ledger `run_id`s).
   - `ContainmentController` **MUST** durably append and `fsync` the entry into `<state_dir>/consumed_recoveries.jcs.ndjson` *before* committing `RECOVERED` to `containment_ledger.jcs.ndjson` / `containment_head.jcs.json` and releasing quarantine.

---

## 7. Exclusive Verifier Authority & Broker Re-Entry Gate (`SPEC-REC-007` .. `SPEC-REC-008`)

### `SPEC-REC-007` — Exclusive Verifier Authority for `TORN_DOWN -> RECOVERED`

1. **Direct Transition Refusal:** `ContainmentController::advance_state(MonotonicState::Recovered, ...)` **MUST** return `Err` unconditionally; no external or in-process caller can advance to `RECOVERED` through `advance_state`.
2. **Cryptographically Verified `complete_verified_recovery`:** Transitioning `TORN_DOWN -> RECOVERED` **MUST** proceed exclusively through `ContainmentController::complete_verified_recovery`, which **MUST** validate in order before mutating state:
   - Controller is registered, `!integrity_compromised`, `state == MonotonicState::TornDown`, `persisted_ledger_state == Some(MonotonicState::TornDown)`, and `auth.fencing_generation == self.containment_epoch` (`auth.target_containment_epoch == self.containment_epoch + 1`);
   - `auth.signer_key_id == trusted_recovery_key_id`, `!trusted_recovery_vk.is_weak()`, and strict Ed25519 verification (`verify_strict`) succeeds over `ASCII("ACDCR-RECOVERY-AUTH-V1\x00") || JCS(unsigned_auth)` under `trusted_recovery_vk`;
   - `auth.original_agent_id == self.agent_id`, `auth.pre_recovery_bundle_id == log.bundle_id`, `auth.pre_recovery_run_id == self.active_run_id == log.run_id`, `log.current_seq() == Some(auth.pre_recovery_head_seq)`, `log.head_record_hash() == auth.pre_recovery_head_record_hash`, and recomputed `pre_recovery_bundle_sha256` over `(log.build_manifest_bytes(), log.raw_events_bytes(), log.build_signed_anchor_bytes_at_current_head)` (or supplied verified pre-recovery anchor bytes) matches `auth.pre_recovery_bundle_sha256`;
   - `<state_dir>/consumed_recoveries.jcs.ndjson` anti-replay and fresh-runtime checks (`SPEC-REC-006`) pass;
   - `baseline_store` verifies `<restored_baseline_hash>.blob` and `<restored_baseline_hash>.meta.jcs.json` and atomically restores verified baseline bytes to `target_workspace_file`;
   - The in-log `RECOVERY_ATTESTATION` event is constructed at `seq = auth.pre_recovery_head_seq + 1` with `timestamp_unix_ms = auth.in_log_attestation_timestamp_unix_ms`, its `record_hash` equals `auth.in_log_event_record_hash`, and `auth.in_log_event_signature` passes `verify_strict` under `trusted_recovery_vk`;
   - Consumption is `fsync`-persisted to `consumed_recoveries.jcs.ndjson`, durable containment advances `TORN_DOWN -> RECOVERED`, and broker/supervisor gates are released strictly under `auth`.

---

### `SPEC-REC-008` — Authenticated Broker Quarantine Release & Re-Entry Enforcement

1. **Authenticated Release Only:** `AcdcrBroker` **MUST NOT** expose an unauthenticated `release_agent_quarantine_for_verified_recovery(&mut self, agent_id)` method. Releasing quarantine **MUST** require `(agent_id, auth_jcs_bytes, trusted_recovery_key_id, trusted_recovery_vk)` and verify:
   - Strict Ed25519 signature over `"ACDCR-RECOVERY-AUTH-V1\x00" || JCS(unsigned_auth)` under `trusted_recovery_vk` (`!is_weak()`) with `signer_key_id == trusted_recovery_key_id`;
   - `auth.original_agent_id == agent_id`, `auth.prior_leases_revoked == true`, `auth.gated_initial_actions_count >= 1`, `auth.fencing_generation == hydrated.containment_epoch`, and `auth.target_containment_epoch == hydrated.containment_epoch + 1`;
   - Every existing lease for `agent_id` in `active_leases` has `revoked == true` (any unrevoked prior lease **MUST** fail closed);
   - Neither `auth.recovery_operation_id` nor `auth.new_run_lease_id` has been previously consumed or issued at the broker.
2. **Automatic Ingress Quarantine & Bounded First-Lease Gate:** Upon verified release, `AcdcrBroker` **MUST**:
   - Insert all hashes in `auth.quarantined_input_hashes` into `quarantined_input_hashes` immediately so re-ingestion at `handle_mcp_tool_call` is blocked;
   - Record a mandatory re-entry policy for `(agent_id, auth.target_containment_epoch)` requiring the post-recovery `issue_run_lease_with_ttl` call to satisfy `lease_id == auth.new_run_lease_id`, `run_id != auth.pre_recovery_run_id`, and `gated_initial_actions >= auth.gated_initial_actions_count` (`>= 1`), rejecting any non-compliant post-recovery lease attempt fail-closed.
