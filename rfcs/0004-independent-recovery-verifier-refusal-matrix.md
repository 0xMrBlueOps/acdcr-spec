# RFC-0004: Independent Recovery Verifier Refusal Matrix, Evidence-Derived Reconciliation, and Anti-Replay Fencing

- **RFC ID:** `RFC-0004`
- **Introduces:** `ACDCR-SPEC-06` (`specs/v0.1-draft/06-independent-recovery-verifier-and-refusal-matrix.md`, `v0.1-draft`)
- **Stage 1 & Stage 2 Freeze Compatibility:** Zero changes to `ACDCR-SPEC-01..03`, `ACDCR-SPEC-05` (`RFC-0003`), `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, `acdcr-supervisor`, or `acdcr-cleanroom-verifier-py`. Preserves the exact 15-field `SPEC-REC-001` wire format of `recovery_attestation.jcs.json` for offline bundle verifiers while closing all host/enclave recovery authorization bypasses.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Adversarial Gap Summary

Adversarial inspection of `acdcr-recovery-verifier` (`src/lib.rs`, `src/main.rs`) and `acdcr-broker` (`src/lib.rs`) prior to Stage 3 identified seven recovery-boundary defects (`Gap R1`–`Gap R7`):

1. **Blind Signing Oracle (`Gap R1`):** `acdcr-recovery-verifier --sign-event-hash` signed arbitrary caller-supplied `--record-hash` values under the sealed `recovery_verifier` private key without validating any evidence bundle, baseline provenance, side-effect ledger, or lease state.
2. **Unverified Caller-Supplied Summary Counts & Pre-Verify File Write (`Gap R2`):** `--attest-bundle` trusted caller-claimed `first_tainted_seq`, `write_summary`, and `quarantined_input_hashes` from `--request-jcs` instead of independently deriving them from verified `events.jcs.ndjson` and a post-baseline side-effect compensation ledger, and wrote `--out` to disk *before* running `verify_bundle_inputs`.
3. **Unauthenticated `TORN_DOWN -> RECOVERED` Transition (`Gap R3`):** `ContainmentController::complete_verified_recovery` and `advance_state(MonotonicState::Recovered)` accepted no signed recovery authorization token and no pinned `recovery_verifier` `VerifyingKey`, relying on an unsigned JSON string check (`"event_type" == "RECOVERY_ATTESTATION"`).
4. **Missing Replay Registry, Operation ID, Fresh Runtime Identity & Fencing Token (`Gap R4`):** Attestations lacked `recovery_operation_id`, `pre_recovery_bundle_sha256`, `original_agent_id`, `fresh_runtime_id`, `fencing_generation`, and durable anti-replay registries—allowing historical Epoch 1 attestations to be replayed in Epoch 2.
5. **Unverified Baseline Provenance & Raw File I/O (`Gap R5`):** `ContentAddressedBaselineStore` lacked canonical `<hash>.meta.jcs.json` provenance (`agent_id`, `run_id`, `baseline_created_seq`), `O_NOFOLLOW | O_NONBLOCK` regular-file validation, and atomic `fsync` writes.
6. **Unauthenticated Broker Quarantine Release & Unenforced Re-Entry Obligations (`Gap R6`):** `AcdcrBroker::release_agent_quarantine_for_verified_recovery` required no `recovery_verifier` cryptographic proof, did not auto-populate `quarantined_input_hashes`, and did not enforce `(new_run_lease_id, gated_initial_actions >= N >= 1)` on the post-recovery lease.
7. **Custody File & Input Hygiene (`Gap R7`):** `--sealed-seed` and verifier CLI inputs lacked `O_NOFOLLOW | O_NONBLOCK` regular-file checks, POSIX owner-only permission enforcement (`mode & 0o077 == 0`), and `SPEC-CUST-001(4)` custody path separation outside `/var/lib/acdcr/`.

---

## 2. Summary of Normative Additions (`ACDCR-SPEC-06`: `SPEC-REC-002` .. `SPEC-REC-008`)

- **`SPEC-REC-002`:** Removes `--sign-event-hash`; enforces `O_NOFOLLOW | O_NONBLOCK` + owner-only mode + non-`/var/lib/acdcr/` custody checks on `--sealed-seed`; verifies the complete pre-recovery `TORN_DOWN` evidence bundle in memory first; and writes `--out` strictly via atomic **`write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`** *only after* all verification checks, signing, and durable registry commits succeed (zero partial or stray output files on refusal).
- **`SPEC-REC-003`:** Derives `true_first_tainted_seq` and `true_tainted_input_hashes` directly from verified `events.jcs.ndjson` and validates `<restored_baseline_hash>.blob` + `<restored_baseline_hash>.meta.jcs.json` on disk (`baseline_created_seq < true_first_tainted_seq`).
- **`SPEC-REC-004`:** Reconciles every post-baseline committed `ALLOW` write in `events.jcs.ndjson` 1:1 against `side_effect_ledger.jcs.json`, refusing missing/extra/mismatched entries, any `UNKNOWN` write, or any uncompensated `MUST_COMPENSATE` write.
- **`SPEC-REC-005`:** Binds `recovery_authorization.jcs.json` (`"ACDCR-RECOVERY-AUTH-V1\x00"`) to `recovery_operation_id`, `pre_recovery_bundle_sha256`, `restored_baseline_hash` & provenance, `original_agent_id`, `fresh_runtime_id`, `fencing_generation`, re-entry lease obligations, and the exact canonical `in_log_event_record_hash` / `in_log_event_signature` at `seq = pre_recovery_head_seq + 1`.
- **`SPEC-REC-006`:** Enforces durable anti-replay registries (`recovery_ops_registry.jcs.ndjson` in the verifier and `<state_dir>/consumed_recoveries.jcs.ndjson` in the controller) using `O_NOFOLLOW | O_NONBLOCK` + `fsync`, requiring `recovery_ops_registry.jcs.ndjson` to be durably `fsync`-committed *before* `recovery_authorization.jcs.json` is emitted.
- **`SPEC-REC-007`:** Blocks direct `advance_state(MonotonicState::Recovered)` calls; restricts `TORN_DOWN -> RECOVERED` exclusively to verified `RecoveryAuthorization` tokens signed by the pinned `recovery_verifier` key.
- **`SPEC-REC-008`:** Requires verified `RecoveryAuthorization` at `AcdcrBroker` quarantine release, auto-blocks `quarantined_input_hashes`, verifies prior leases are revoked, and enforces `(new_run_lease_id, gated_initial_actions >= N)` on the post-recovery epoch lease.
