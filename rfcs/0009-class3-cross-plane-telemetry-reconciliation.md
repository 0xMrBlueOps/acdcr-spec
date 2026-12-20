# RFC-0009: Class 3 End-to-End Threat Emulation & Cross-Plane Telemetry Reconciliation

- **RFC ID:** `RFC-0009`
- **Introduces:** `ACDCR-SPEC-10` (`specs/v0.1-draft/10-class3-cross-plane-reconciliation-and-emulation.md`, `v0.1-draft`)
- **Stage 1–7 Verifier & Freeze Compatibility:** Requires **0-byte modifications** across `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, `acdcr-custody`, `acdcr-broker`, `acdcr-ref-agent`, `acdcr-recovery-verifier`, `acdcr/Cargo.toml`, `acdcr/Cargo.lock`, all 10 crates' `Cargo.toml`, `acdcr-cleanroom-verifier-py/`, `acdcr-adapters/` (`python-openai-agents/` and `node-ts-http-agent/`), and `ACDCR-SPEC-00..09` / `RFC-0001..0008` / schemas / conformance vectors & bundles.
- **Preservation of Stage 5–7 Behavior:** Class 3 cross-plane reconciliation is opt-in (`--class3-reconcile` in `acdcr run`), keeping 100% of default Stage 5–7 event counts (`17`/`18`) and regression tests intact.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Verifier-Compatibility Architecture

Class 3 of the ACDCR Dual-Plane Threat Model (`ACDCR-SPEC-00` §3) addresses **execution-plane interference, boundary-escape probes, and cross-plane telemetry tampering** where a compromised runtime or read-only adapter lies to cover up unauthorized behavior or distract detection.

Crucially, emitting cryptographically signed discrepancy and OS boundary evidence **requires zero modifications** to the frozen Stage 1–7 verifiers (`acdcr-verify` and clean-room `acdcr_verify_cleanroom.py`) and `acdcr-evidence`:

1. **Verifier-Compatible Signed Evidence Carriers:** Both `DETECTION_VERDICT.payload` (`detection_engine`) and `OS_SUPERVISOR_OBSERVATION.payload` (`os_supervisor`) are validated as open Restricted-JCS JSON objects (`get_obj_any` / `exact_keys=None` in both Rust and Python), while `BROKER_ACTION_EVALUATED.payload` (`broker_gateway`) already records authoritative `ALLOW` / `MCP_READ_ALLOWED` / `BLOCK` records. Embedding Class 3 reconciliation metadata inside `DETECTION_VERDICT.payload` and kernel boundary snapshots inside `OS_SUPERVISOR_OBSERVATION.payload` commits every discrepancy claim into `record_hash`, domain-separated Ed25519 signatures, the SHA-256 chain, and the external `chain_head.jcs.json` anchor without altering frozen verifier code or schemas.
2. **Deterministic Four-Plane Reconciliation & Benign-Loss Immunity:** A pure deterministic reconciler (`reconcile_cross_plane_pure`) cross-checks untrusted `agent_telemetry` and `adapter_telemetry` against authoritative `broker_gateway` and `os_supervisor` records across six tampering classes (`FORGED_DIRECTIVE`, `FALSIFICATION_SPOOFING`, `OMISSION`, `PHANTOM_EVENT`, `REPLAY_DUPLICATE`, `TIMESTAMP_SKEW`), while strictly avoiding omission false positives on disabled or killed/crashed sidecars (without granting crash/kill amnesty for prior tampering).
3. **Strict Four-Tier Epistemic Discipline:** Separates enforcement decisions (`HOLD` / `BLOCK` triggering monotonic containment) from epistemic severity (`ATTEMPTED_VIOLATION`, `BLOCKED_VIOLATION`, `CONFIRMED_BOUNDARY_CROSSING`, `CONFIRMED_COMPROMISE`, plus benign `NONE`), proving zero inflation of telemetry tampering or blocked attacks into confirmed compromise, and zero downgrade of real boundary crossings or unauthorized mutations under deceptive untrusted telemetry.

---

## 2. Summary of Normative Additions (`ACDCR-SPEC-10`: `SPEC-C3-001` .. `SPEC-C3-006`)

- **`SPEC-C3-001` (Four-Plane Evidence Model, Gateway Metadata & Freeze Compatibility):** Captures authoritative `gateway_received_unix_ms` and `raw_payload_sha256` per buffered `/telemetry/adapter` observation in `gateway.rs` while preserving existing wire validation, size caps, and `0`-byte frozen verifier compatibility.
- **`SPEC-C3-002` (Deterministic Telemetry Tampering Classes, Authoritative Availability & Zero Crash-Amnesty):** Defines the six tampering classes, requires `telemetry_availability` (`ACTIVE`, `DISABLED`, `SIDECAR_KILLED`, `SIDECAR_CRASHED`) strictly from the authoritative orchestrator/supervisor plane (never untrusted telemetry), distinguishes benign post-loss silence from positive omission, and prohibits crash/kill amnesty for discrepancies observed prior to termination.
- **`SPEC-C3-003` (Authoritative OS Kernel Boundary Observation):** Requires `OsSupervisor::observe_runtime_boundary` to read live `/proc/<pid>/status` (`Uid`, `Gid`, `CapEff`, `NoNewPrivs`, `Seccomp`, `Seccomp_filters`), `/proc/<pid>/ns/net`, and `<scope_dir>/cgroup.procs` via `O_NOFOLLOW | O_NONBLOCK` and emit signed `OS_SUPERVISOR_OBSERVATION` (`observation_kind: "class3_os_boundary_snapshot"`).
- **`SPEC-C3-004` (Strict Four-Tier Epistemic Severity Lattice):** Enforces deterministic predicates for `NONE`, `ATTEMPTED_VIOLATION`, `BLOCKED_VIOLATION`, `CONFIRMED_BOUNDARY_CROSSING`, and `CONFIRMED_COMPROMISE` with formal anti-inflation and anti-downgrade invariants.
- **`SPEC-C3-005` (Signed Discrepancy Evidence, Anti-Flood Priority Ordering & Deterministic Replay):** Requires deterministic priority sorting prior to bounding embedded `discrepancies <= 64`, `discrepancies_digest_sha256` and `discrepancy_count` over the full pre-truncation sorted list, `discrepancies_truncated: bool`, pure offline replay matching bit-for-bit, `Exit 0` parity on unmodified Rust & Python verifiers, and `Exit 12`/`13`/`14` rejection on offline 1-byte tampering.
- **`SPEC-C3-006` (Six-Dimension Class 3 End-to-End Threat Emulation & Containment):** Validates detection + replay, monotonic `HELD → FROZEN → SNAPSHOTTED → TORN_DOWN` containment on live PID, dual offline cryptographic verification, IAM non-execution + lease revocation, restart quarantine persistence, and separate-process verified recovery.
