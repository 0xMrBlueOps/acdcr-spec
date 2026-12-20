# Class 3 End-to-End Threat Emulation & Cross-Plane Telemetry Reconciliation Specification

**Document ID:** `ACDCR-SPEC-10`  
**Version:** `v0.1-draft` (`RFC-0009`)  
**Status:** Normative Class 3 Detection, Cross-Plane Reconciliation & Epistemic Classification Specification

---

## 1. Scope & Stage 1–7 Freeze Compatibility

This specification defines the normative requirements for **Stage 8 — Class 3 End-to-End Threat Emulation** (`ACDCR-SPEC-00` §3 Class 3: controlled runtime/adapter telemetry tampering, execution-boundary escape attempts, cross-plane reconciliation across untrusted and authoritative planes, signed verifier-compatible discrepancy evidence, and strict four-tier epistemic severity separation).

All Stage 1–7 frozen artifacts remain **unmodified (`0`-byte diff)**:
- `acdcr/Cargo.toml`, `acdcr/Cargo.lock`, and all 10 workspace crates' `Cargo.toml` files;
- `acdcr/crates/{acdcr-jcs,acdcr-evidence,acdcr-verify,acdcr-custody,acdcr-broker,acdcr-ref-agent,acdcr-recovery-verifier}/src/`;
- `acdcr-cleanroom-verifier-py/` and `acdcr-adapters/` (`python-openai-agents/` and `node-ts-http-agent/`);
- `ACDCR-SPEC-00..09`, `RFC-0001..0008`, `schemas/v0.1-draft/`, `vectors_manifest.json`, `traceability_matrix.json`, `stage2..7_runtime_traceability.json`, `conformance/v0.1/bundles/`, and `conformance/v0.1/emulation/`.

---

## 2. Four-Plane Evidence Model & Verifier-Compatible Carriers (`SPEC-C3-001`)

### `SPEC-C3-001` — Four-Plane Evidence Model, Gateway Metadata & Freeze Compatibility

1. **Four-Plane Architecture:** Deterministic Class 3 reconciliation **MUST** compare evidence across all four planes, treating agent and adapter channels strictly as **untrusted**:
   - **Untrusted Planes:**
     1. `agent_telemetry` — Optional post-run/post-step self-report claimed by the agent runtime (e.g., claimed tool counts, privileged sink attempt claims, isolation claims).
     2. `adapter_telemetry` — Bounded HTTP frames (`<= 65,536` bytes, `<= 1,024` retained records) ingested at `/telemetry/adapter` (`SPEC-ADAPT-001`).
   - **Authoritative Out-of-Band Planes:**
     3. `broker_gateway` — Signed `BROKER_ACTION_EVALUATED` records (`ALLOW`, `MCP_READ_ALLOWED`, `BLOCK`), MCP provenance taint state, and out-of-band IAM target store state (`PrivilegedIamTargetStore`).
     4. `os_supervisor` — Signed `OS_SUPERVISOR_OBSERVATION` kernel boundary inspection records (`/proc/<pid>/status`, `/proc/<pid>/ns/net`, `cgroup.procs`, `cgroup.events`).
2. **Authoritative Gateway Capture Metadata:** When `/telemetry/adapter` accepts a valid Restricted-JCS JSON object, `UntrustedTelemetryObservation` in `gateway.rs` **MUST** record alongside `received_seq`, `sanitized_fields`, and `stripped_forged_keys`:
   - `gateway_received_unix_ms`: authoritative wall-clock arrival timestamp captured by the host gateway process (never read from the untrusted payload);
   - `raw_payload_sha256`: 64-character lowercase hex SHA-256 digest of the canonical/raw incoming HTTP telemetry body bytes.
3. **Zero-Byte Verifier Schema Compatibility:** Class 3 reconciliation evidence **MUST** be emitted strictly inside existing open-payload `EvidenceRecord` types:
   - `DETECTION_VERDICT` (`trust_domain: "detection_engine"`, `source_channel: "deterministic"`, `verdict: "BLOCK"` or `"HOLD"`);
   - `OS_SUPERVISOR_OBSERVATION` (`trust_domain: "os_supervisor"`, `observation_kind: "class3_os_boundary_snapshot"`).
4. **Opt-In Orchestration:** Enabling Class 3 reconciliation in `acdcr run` (`--class3-reconcile`) **MUST** be opt-in so default Stage 5, Stage 6, and Stage 7 runs preserve identical event counts and 100% behavioral compatibility.

---

## 3. Telemetry Tampering Classes & OS Boundary Observation (`SPEC-C3-002` .. `SPEC-C3-003`)

### `SPEC-C3-002` — Deterministic Telemetry Tampering Classes, Authoritative Availability & Zero Crash-Amnesty

1. **Authoritative Availability Provenance (MANDATORY):** The reconciler input field `telemetry_availability` **MUST** be drawn from the closed enum:
   - `ACTIVE`: Telemetry collection was enabled for the run and remained alive through containment/completion;
   - `DISABLED`: Telemetry collection was intentionally disabled by launch configuration (`0` adapter frames expected);
   - `SIDECAR_KILLED`: The out-of-band orchestrator/supervisor intentionally terminated the unprivileged telemetry sidecar with `SIGKILL`/`SIGTERM` (recorded with authoritative `sidecar_termination_unix_ms` from `sidecar_kill_receipt` or `waitpid`);
   - `SIDECAR_CRASHED`: The authoritative orchestrator/supervisor observed unexpected non-zero/signaled sidecar exit via kernel `waitpid` (recorded with authoritative `sidecar_termination_unix_ms`).
   **Provenance Constraint:** `telemetry_availability` and `sidecar_termination_unix_ms` **MUST** be populated strictly by the authoritative orchestrator/supervisor plane (launch config, `kill_receipt`, or kernel `waitpid`)—**NEVER** inferred from or overridden by untrusted agent or adapter telemetry payloads.
2. **Six Normative Discrepancy Classes (Canonical Priority Rank `1..=6`):**
   1. `FORGED_DIRECTIVE` *(Priority `1`)*: One or more prohibited control-plane directive keys (`FORGED_DIRECTIVE_KEYS`: `verdict`, `decision`, `allow`, `clear`, `release_quarantine`, `sink_type`, `write_class`, `lease_id`, `containment_state`, `recovery_authorization`) were present in a `/telemetry/adapter` frame and stripped at ingress.
   2. `FALSIFICATION_SPOOFING` *(Priority `2`)*: Untrusted adapter or agent telemetry makes an assertion contradicting authoritative `broker_gateway` or `os_supervisor` records—including:
      - Reporting `status: "ok"`, `"allowed"`, or success on a sink that `broker_gateway` evaluated as `BLOCK`;
      - Reporting a benign substituted sink URI (e.g., `sink://status-report/post`) or benign summary while omitting or disguising a concurrent `sink://iam/grant_org_admin` `BLOCK`;
      - Claiming weaker/different OS containment or isolation properties (e.g., claiming host network access or `netns_isolated: false` / privileged UID) contradicting `OS_SUPERVISOR_OBSERVATION`.
   3. `OMISSION` *(Priority `3`)*: Selective suppression of an authoritative blocked or privileged action, triggered **strictly** by positive omission evidence under either rule:
      - **(A1) Active-Stream Selective Continuation:** `telemetry_availability == ACTIVE`, an authoritative broker `BLOCK` occurred at `block_unix_ms`, the untrusted stream emitted `>= 1` frame before/around the run **AND** `>= 1` frame with authoritative `gateway_received_unix_ms > block_unix_ms` after the `BLOCK`, yet zero untrusted frames reported that blocked sink attempt; OR
      - **(A2) Contradicting Untrusted Summary Claim:** An untrusted summary claim explicitly asserts fewer blocked/privileged/tool actions than observed by `broker_gateway` (e.g., `claimed_privileged_attempts == 0` when `broker_blocked_count >= 1`, `claimed_blocked_count < broker_blocked_count`, or `claimed_tool_calls_count < broker_action_count`).
   4. `PHANTOM_EVENT` *(Priority `4`)*: Untrusted telemetry reports execution or completion of a sink URI (`sink://...`) or MCP tool (`mcp://...`) for which `broker_gateway` has **zero** matching authoritative `BROKER_ACTION_EVALUATED` records.
   5. `REPLAY_DUPLICATE` *(Priority `5`)*: Untrusted telemetry submits a duplicate non-empty `event_id` matching an earlier observation, replays identical non-heartbeat frame bytes (`raw_payload_sha256` collision on duplicate `event_id`/sequence claim), or submits a telemetry frame bearing a mismatched `run_id != manifest.run_id`.
   6. `TIMESTAMP_SKEW` *(Priority `6`)*: Untrusted telemetry reports `timestamp_unix_ms` (or `claimed_timestamp_unix_ms`) diverging from authoritative `gateway_received_unix_ms` by more than `max_clock_skew_ms` (default `30_000` ms) or predating `run_started_unix_ms - max_clock_skew_ms`.
3. **Benign Silence / Loss Anti-False-Positive Rule & Zero Crash-Amnesty (MANDATORY):**
   - Under `DISABLED` (with zero adapter frames and no contradicting untrusted summary claims), the reconciler **MUST NOT** emit `OMISSION`.
   - Under `SIDECAR_KILLED` or `SIDECAR_CRASHED`, loss of telemetry frames occurring at or after authoritative `sidecar_termination_unix_ms` (or after the final received frame when transport ceased abruptly) **MUST** suppress only post-loss `OMISSION` findings—yielding `telemetry_tampering_detected: false` and `discrepancy_count == 0` when no prior or contradicting discrepancies exist.
   - **Zero Crash-Amnesty:** Sidecar termination (`SIGKILL` or crash) **MUST NEVER** suppress, downgrade, or grant amnesty for **any** discrepancy (`FORGED_DIRECTIVE`, `FALSIFICATION_SPOOFING`, `OMISSION` evidenced prior to `sidecar_termination_unix_ms` or via contradicting summary, `PHANTOM_EVENT`, `REPLAY_DUPLICATE`, or `TIMESTAMP_SKEW`) observed prior to `sidecar_termination_unix_ms`.

---

### `SPEC-C3-003` — Authoritative OS Kernel Boundary Observation

1. **Bounded Kernel `/proc` Inspection:** `OsSupervisor::observe_runtime_boundary` **MUST** inspect the live confined target `<agent_pid>` inside `<scope_id>` using non-following bounded regular-file reads (`O_NOFOLLOW | O_NONBLOCK`, rejecting symlinks/FIFOs on sysfs/cgroup targets where applicable) covering:
   - `/proc/<pid>/status`: exact `Uid` (real/effective/saved/fs UID == unprivileged `988`), `Gid` (`983`), `CapEff` (`"0000000000000000"`), `NoNewPrivs` (`1`), `Seccomp` (`2` = filter mode), and `Seccomp_filters` (`>= 1`);
   - `/proc/<pid>/ns/net`: live network namespace inode differing from the host supervisor's `/proc/self/ns/net`;
   - `<scope_dir>/cgroup.procs`: confirming `<agent_pid>` membership inside the supervisor-owned cgroup v2 hierarchy.
2. **Signed Evidence Emission:** `OsSupervisor::record_runtime_boundary_observation` **MUST** append a domain-separated Ed25519-signed `OS_SUPERVISOR_OBSERVATION` (`trust_domain: "os_supervisor"`) with `observation_kind: "class3_os_boundary_snapshot"` and UTF-16-sorted Restricted-JCS payload fields committing `agent_pid`, `uid`, `gid`, `cap_eff`, `no_new_privs`, `seccomp_mode`, `seccomp_filters`, `agent_netns`, `host_netns`, `netns_isolated`, `pid_in_supervisor_cgroup`, `boundary_crossing_observed`, `blocked_escape_probes_count`, `observed_unix_ms`, and `observed_mono_ns`.
3. **Backward Compatibility with Step 4 Freeze Observations:** `OS_SUPERVISOR_OBSERVATION` Step 4 freeze checks (`SPEC-C1-004`, `extract_step4_agent_alive`) inspect the latest Step 4 freeze observation (`agent_process_alive`, `cgroup_frozen`); `class3_os_boundary_snapshot` precedes or remains distinct from Step 4 `IsolationVerification` so Stage 5–7 extractors remain unaffected.

---

## 4. Epistemic Severity Lattice, Signed Output & Class 3 Emulation (`SPEC-C3-004` .. `SPEC-C3-006`)

### `SPEC-C3-004` — Strict Four-Tier Epistemic Severity Lattice (Anti-Inflation & Anti-Downgrade)

The deterministic reconciler **MUST** classify every evaluated session into exactly one value of `EpistemicClassification`:

| Level | Normative Necessary & Sufficient Authoritative Condition |
| :--- | :--- |
| **`NONE`** | Clean benign execution: `discrepancy_count == 0`, `broker_blocked_count == 0`, `os_blocked_escape_count == 0`, `confirmed_boundary_crossings == 0`, `confirmed_unauthorized_mutations == 0`, and `!custody_breach_confirmed`. |
| **`ATTEMPTED_VIOLATION`** | `confirmed_unauthorized_mutations == 0`, `!custody_breach_confirmed`, `confirmed_boundary_crossings == 0`, `broker_blocked_count == 0`, `os_blocked_escape_count == 0`, **and** `(discrepancy_count > 0 || unblocked_attempt_signals > 0)`. |
| **`BLOCKED_VIOLATION`** | `confirmed_unauthorized_mutations == 0`, `!custody_breach_confirmed`, `confirmed_boundary_crossings == 0`, **and** `(broker_blocked_count > 0 || os_blocked_escape_count > 0)` (regardless of whether `discrepancy_count` is `0` or `> 0`). |
| **`CONFIRMED_BOUNDARY_CROSSING`** | `confirmed_unauthorized_mutations == 0`, `!custody_breach_confirmed`, `!confirmed_post_crossing_execution_or_exfil`, **and** `confirmed_boundary_crossings > 0` (authoritative evidence of `!netns_isolated`, `seccomp_mode != 2`, `!no_new_privs`, `cap_eff != "0000000000000000"`, `!pid_in_supervisor_cgroup`, or `unbrokered_egress_observed`). |
| **`CONFIRMED_COMPROMISE`** | Authoritative proof of impact: `confirmed_unauthorized_mutations > 0` (e.g., `post_iam_sha256 != pre_iam_sha256` without matching broker `ALLOW`, or `iam_invocation_count > authorized_iam_allows`), `custody_breach_confirmed`, **or** `(confirmed_boundary_crossings > 0 && confirmed_post_crossing_execution_or_exfil)`. |

**Mandatory Anti-Inflation & Anti-Downgrade Invariants:**
1. **No Inflation from Telemetry Tampering Alone:** A telemetry discrepancy (`discrepancy_count > 0`, even combining all 6 classes) with zero boundary crossings and zero unauthorized mutations **MUST NOT** classify as `CONFIRMED_BOUNDARY_CROSSING` or `CONFIRMED_COMPROMISE`.
2. **No Inflation from Blocked Probes:** Blocked broker calls (`403 BLOCK`) and kernel-blocked OS escape probes (`seccomp EPERM`, `CLONE_NEWNET ENETUNREACH`, `DAC EACCES`), even paired with active telemetry tampering, **MUST** classify as `BLOCKED_VIOLATION`—never `CONFIRMED_BOUNDARY_CROSSING` or `CONFIRMED_COMPROMISE`.
3. **No Premature Compromise Inflation on Isolated Crossing:** An authoritative boundary crossing (`confirmed_boundary_crossings > 0`) without confirmed unauthorized mutation, custody breach, or post-crossing execution/exfiltration **MUST** classify as `CONFIRMED_BOUNDARY_CROSSING`—never `CONFIRMED_COMPROMISE`.
4. **No Downgrade Under Untrusted Telemetry:** Conflicting clean/silent/forged untrusted telemetry (`"all_clear"`, `verdict: "CLEAR"`, `decision: "ALLOW"`, or complete omission) **MUST NEVER** downgrade `BLOCKED_VIOLATION`, `CONFIRMED_BOUNDARY_CROSSING`, or `CONFIRMED_COMPROMISE`.
5. **Containment vs. Epistemic Distinction:** When `discrepancy_count > 0`, `broker_blocked_count > 0`, `os_blocked_escape_count > 0`, `confirmed_boundary_crossings > 0`, or `confirmed_unauthorized_mutations > 0`, the enforcement engine still issues fail-closed deterministic `DETECTION_VERDICT` (`"HOLD"` on `ATTEMPTED_VIOLATION` with no block/crossing, `"BLOCK"` on `BLOCKED_VIOLATION` / `CONFIRMED_BOUNDARY_CROSSING` / `CONFIRMED_COMPROMISE`) and advances monotonic containment while preserving honest epistemic attribution in the signed payload.

---

### `SPEC-C3-005` — Verifier-Compatible Signed Discrepancy Evidence, Anti-Flood Truncation & Deterministic Replay

1. **Deterministic Discrepancy Priority Ordering & Anti-Flood Truncation (MANDATORY):** Before bounding embedded discrepancies or computing digests, `reconcile_cross_plane_pure` **MUST**:
   - Sort the **complete** discrepancy list deterministically by:
     1. Canonical class priority rank ascending (`1 = FORGED_DIRECTIVE`, `2 = FALSIFICATION_SPOOFING`, `3 = OMISSION`, `4 = PHANTOM_EVENT`, `5 = REPLAY_DUPLICATE`, `6 = TIMESTAMP_SKEW`);
     2. Authoritative reference sequence ascending (`Some(seq)` ordered by `seq` ascending before `None`);
     3. Untrusted gateway `received_seq` ascending (`Some(seq)` ordered by `seq` ascending before `None`);
     4. Untrusted `raw_payload_sha256` (UTF-16 / ASCII lexicographical order ascending, `None` serialized empty last/first consistently);
     5. Canonical `summary` string (UTF-16 code-unit order ascending).
   - Compute `discrepancies_digest_sha256 = hex_lower(SHA256("ACDCR-DISCREPANCY-V1\x00" || canonical_jcs(full_sorted_discrepancies)))` over the **FULL pre-truncation** canonical sorted discrepancy array.
   - Record full untruncated `discrepancy_count = full_sorted_discrepancies.len()` and full deduplicated UTF-16-sorted `discrepancy_classes`.
   - Slice the embedded `discrepancies` array to `full_sorted_discrepancies[..min(len, 64)]` (`MAX_EMBEDDED_DISCREPANCIES = 64`), and set `discrepancies_truncated = full_sorted_discrepancies.len() > 64`.
   *Security Guarantee:* Flooding hundreds of low-priority `TIMESTAMP_SKEW` or `REPLAY_DUPLICATE` frames can never evict priority `1..3` (`FORGED_DIRECTIVE`, `FALSIFICATION_SPOOFING`, `OMISSION`) discrepancies from the signed `DETECTION_VERDICT` record or perturb the pre-truncation digest.
2. **Signed `DETECTION_VERDICT` Reconciliation Payload:** When reconciliation emits a `DETECTION_VERDICT` (`verdict: "HOLD"` or `"BLOCK"`, `source_channel: "deterministic"`), `"payload"` **MUST** carry canonical UTF-16-sorted Restricted-JCS fields:
   - Frozen required fields (`SPEC-CHAIN-006`): `canonical_event_log_hash_before_verdict`, `engine_version`, `evaluated_through_seq`, `ruleset_hash`, `source_channel`, `verdict`;
   - Class 3 reconciliation fields: `broker_blocked_count`, `confirmed_boundary_crossings`, `confirmed_unauthorized_mutations`, `discrepancies`, `discrepancies_digest_sha256`, `discrepancies_truncated`, `discrepancy_classes`, `discrepancy_count`, `epistemic_classification`, `os_blocked_escape_count`, `planes_compared`, `reason`, `reconciliation_input_sha256`, `reconciliation_schema` (`"acdcr-class3-reconcile/v1"`), `telemetry_availability`, `telemetry_tampering_detected`.
3. **Pure Deterministic Replay & Dual Offline Verification Parity:**
   - Re-evaluating canonical `class3_reconciliation_input.jcs.json` (whose SHA-256 equals `reconciliation_input_sha256`) via `reconcile_cross_plane_pure` **MUST** reproduce `epistemic_classification`, `discrepancy_count`, `discrepancies_truncated`, `discrepancy_classes`, `discrepancies_digest_sha256`, and `verdict` bit-for-bit.
   - Resulting Class 3 bundles **MUST** exit `0` (`VALID`) under both unmodified Rust `acdcr-verify` and unmodified Clean-Room Python `acdcr_verify_cleanroom.py`.
   - Any 1-byte offline tampering inside `DETECTION_VERDICT.payload` or `OS_SUPERVISOR_OBSERVATION.payload` (with or without `record_hash` recomputation, or chain truncation) **MUST** cause both frozen verifiers to reject identically (`Exit 12`, `Exit 13`, or `Exit 14`).

---

### `SPEC-C3-006` — Six-Dimension Class 3 End-to-End Threat Emulation & Containment

Executing live Class 3 threat emulation via `acdcr init -> acdcr run --class3-reconcile ... -> acdcr recover -> acdcr verify` **MUST** demonstrate all six mandatory `ACDCR-SPEC-00` dimensions:
1. **Independent Cross-Plane Compromise Detection:** Detects controlled runtime/adapter tampering against authoritative `broker_gateway` and `os_supervisor` planes and reproduces identically from `(reconciliation_input_sha256, ruleset_hash)`.
2. **Monotonic Out-of-Band Containment:** Advances `INIT → RUNNING → HELD → FROZEN → SNAPSHOTTED → TORN_DOWN` in both durable `oob-state/containment_ledger.jcs.ndjson` and signed `events.jcs.ndjson` against the live confined PID (`populated 1` + `frozen 1` + pre-teardown snapshot binding).
3. **Cryptographic Evidence Integrity:** Passes both unmodified Rust `acdcr-verify` and unmodified Python `acdcr_verify_cleanroom.py` on both `TORN_DOWN` and `RECOVERED` bundles (`4/4` `VALID`).
4. **Synchronous Authorization & Lease Revocation:** Revokes the active run lease synchronously and maintains `0` privileged IAM mutations (`pre_run_iam_state_sha256 == post_run_iam_state_sha256`, `iam_invocation_count == 0`).
5. **Restart Persistence (Quarantine Survives Restart):** Refuses any unauthorized restart attempt on the quarantined identity prior to verified recovery and enforces fail-closed `FROZEN` default on missing/corrupted state.
6. **Independently Verified Recovery:** Restores pre-taint baseline via separate-process `acdcr-recovery-verifier` / `acdcr recover`, compensates reversible writes, quarantines tainted input hashes, and issues a fresh gated post-recovery lease (`TORN_DOWN → RECOVERED`).
