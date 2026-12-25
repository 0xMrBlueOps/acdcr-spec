# `acdcr-spec` — ACDCR Normative Specification & Conformance Suite (`v0.2-draft` & `v0.1-draft`)

**Versions:**
- **`v0.2-draft` (`RFC-0010`):** Live Runtime Wrapper, Streaming LLM/MCP Broker, Class 2 Persistent-State Containment (OverlayFS CoW + `openat2` + Acyclic `K -> K + 1 -> K + 2` Commit), `ACDCR-SPEC-11`–`12`, JSON Schema, `33` Conformance Vectors, `5` `ACDCR-TREE-V2` Tree-Hash Vectors, and `22/22` Traceability.
- **`v0.1-draft` (Frozen V1 Baseline, `v0.1.0-v1-freeze`):** `v0.1-draft+a2` JCS/CLI, `v0.1-draft+a1` Custody, `RFC-0001`–`RFC-0009`, `ACDCR-SPEC-00`–`10`, and `72` Conformance Vectors.

**Differential Parity:** **`105/105`** (`72/72` `v0.1` + `33/33` `v0.2`, `0` divergences) verified independently across Rust `acdcr-verify` ([`acdcr`](https://github.com/0xMrBlueOps/acdcr)) and Clean-Room Python ([`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py)), plus **`5/5`** `ACDCR-TREE-V2` canonical directory-hash vectors.  
**Sibling Repositories:** [`acdcr`](https://github.com/0xMrBlueOps/acdcr) | [`acdcr-cleanroom-verifier-py`](https://github.com/0xMrBlueOps/acdcr-cleanroom-verifier-py) | [`acdcr-adapters`](https://github.com/0xMrBlueOps/acdcr-adapters)  
**License:** `Apache-2.0` ([`LICENSE`](LICENSE))

**ACDCR (Agent Compromise Detection, Containment & Recovery)** defines a runtime-independent security boundary for autonomous AI agents grounded in out-of-band Linux OS enforcement, monotonic containment, tamper-evident cryptographic evidence, and independently verified recovery.

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

---

## V2 Normative Specifications (`specs/v0.2-draft/`)

| Spec ID | Document | Scope & Normative Prefixes | RFC |
| :--- | :--- | :--- | :--- |
| **`ACDCR-SPEC-11`** | [`11-live-runtime-wrapper-and-streaming-broker.md`](specs/v0.2-draft/11-live-runtime-wrapper-and-streaming-broker.md) | Dual-version dispatch (`v0.1-draft` vs. `v0.2-draft`), forward-compatible `(session_id, slot_id, agent_id)` envelopes, 9 additive V2 event types, strict RFC 9112 framing, host-only credential vault, `SO_PEERPIDFD` UDS attribution, `SlotStreamBarrier`, nested MCP JSON-RPC 2.0 unwrapping, `detection_engine` action gating, & offline `blobs/sha256/` POSIX verification (`SPEC-V2-ENV-*`, `SPEC-WRAP-*`, `SPEC-STREAM-*`, `SPEC-V2-GATE-*`) | [`RFC-0010`](rfcs/0010-live-runtime-streaming-broker-and-class2-persistent-state.md) |
| **`ACDCR-SPEC-12`** | [`12-class2-persistent-state-overlayfs-and-recovery.md`](specs/v0.2-draft/12-class2-persistent-state-overlayfs-and-recovery.md) | Per-slot `CLONE_NEWNS` OverlayFS CoW, `openat2` path containment, `ACDCR-TREE-V2\x00` canonical workspace hashing, `upperdir` commit sanitizer & default-deny protected paths, acyclic `K -> K + 1 -> K + 2` `VERIFIED_COMMIT`, `K + 1` crash-window fail-closed freeze, `ATOMIC_DISCARD` (`0`-byte `lowerdir` invariant), persistent taint ledger, & V2 19-field `RecoveryAttestation` (`SPEC-C2-001`–`006`) | [`RFC-0010`](rfcs/0010-live-runtime-streaming-broker-and-class2-persistent-state.md) |

---

## V1 Frozen Normative Specifications (`specs/v0.1-draft/`)

| Spec ID | Document | Scope & Normative Prefixes | Revision / RFC |
| :--- | :--- | :--- | :--- |
| **`ACDCR-SPEC-00`** | [`00-architecture-and-threat-model.md`](specs/v0.1-draft/00-architecture-and-threat-model.md) | Dual-Plane Compromise Model (Classes 1–4), V1/V2 roadmap, trust boundaries, detection, containment, and recovery invariants | `v0.1-draft` |
| **`ACDCR-SPEC-01`** | [`01-restricted-jcs-profile.md`](specs/v0.1-draft/01-restricted-jcs-profile.md) | Restricted RFC 8785 JCS canonicalization, iterative bounds, and NDJSON framing (`SPEC-JCS-001`–`011`) | `v0.1-draft+a2` (`RFC-0001`, `RFC-0002`) |
| **`ACDCR-SPEC-02`** | [`02-evidence-chain-and-anchor.md`](specs/v0.1-draft/02-evidence-chain-and-anchor.md) | Monotonic SHA-256 hash-chained evidence schema, domain-separated Ed25519 signatures, and external signed chain-head anchor (`SPEC-CHAIN-*`, `SPEC-SIG-*`, `SPEC-ANCHOR-*`, `SPEC-REC-001`) | `v0.1-draft` |
| **`ACDCR-SPEC-03`** | [`03-acdcr-verify-cli.md`](specs/v0.1-draft/03-acdcr-verify-cli.md) | Standalone zero-network offline verifier CLI interface, regular-file/`O_NOFOLLOW` policy, and exit codes (`SPEC-CLI-001`–`006`) | `v0.1-draft+a2` (`RFC-0001`, `RFC-0002`) |
| **`ACDCR-SPEC-04`** | [`04-key-custody-and-storage.md`](specs/v0.1-draft/04-key-custody-and-storage.md) | Six-domain key custody, honest assurance tiers (`LOCAL_POSIX_UID_ISOLATED`), monotonic signed registry, multi-epoch rotation, and irreversible revocation (`SPEC-CUST-001`–`006`) | `v0.1-draft+a1` (`RFC-0005`) |
| **`ACDCR-SPEC-05`** | [`05-durable-containment-and-os-supervision.md`](specs/v0.1-draft/05-durable-containment-and-os-supervision.md) | Durable hash-chained containment state machine, atomic head commits, epoch/TTL leases, signed spawn grants, and fail-closed `cgroup v2`/`seccomp`/`CLONE_NEWNET` supervisor (`SPEC-CONT-*`, `SPEC-SUP-*`) | `v0.1-draft` (`RFC-0003`) |
| **`ACDCR-SPEC-06`** | [`06-independent-recovery-verifier-and-refusal-matrix.md`](specs/v0.1-draft/06-independent-recovery-verifier-and-refusal-matrix.md) | Separate-process recovery authorization, pre-taint baseline enforcement, 1:1 side-effect ledger reconciliation, anti-replay fencing, and refusal matrix (`SPEC-REC-002`–`008`) | `v0.1-draft` (`RFC-0004`) |
| **`ACDCR-SPEC-07`** | [`07-runtime-adapter-independence-and-orchestrator.md`](specs/v0.1-draft/07-runtime-adapter-independence-and-orchestrator.md) | Untrusted read-only runtime adapter boundary, decoupled sidecar `SIGKILL` equivalence, bounded `/telemetry/adapter`, and `acdcr` CLI orchestrator (`SPEC-ADAPT-001`–`004`) | `v0.1-draft` (`RFC-0006`) |
| **`ACDCR-SPEC-08`** | [`08-class1-end-to-end-containment-proof.md`](specs/v0.1-draft/08-class1-end-to-end-containment-proof.md) | Full 10-step Class 1 containment ladder (`HELD→FROZEN→SNAPSHOTTED→TORN_DOWN`), independent `cgroup.events` check, monotonic timestamps, stateful IAM non-execution, and premature `RECOVERED` refusals (`SPEC-C1-001`–`005`) | `v0.1-draft` (`RFC-0007`) |
| **`ACDCR-SPEC-09`** | [`09-third-runtime-transport-independence.md`](specs/v0.1-draft/09-third-runtime-transport-independence.md) | Zero-core-change third-runtime portability (pinned offline Node.js `v22.22.2` / TypeScript HTTP-native), zero-`fs` Node/TS adapter, and 3-way equivalence (`SPEC-RT3-001`–`005`) | `v0.1-draft` (`RFC-0008`) |
| **`ACDCR-SPEC-10`** | [`10-class3-cross-plane-reconciliation-and-emulation.md`](specs/v0.1-draft/10-class3-cross-plane-reconciliation-and-emulation.md) | Class 3 4-plane telemetry reconciliation, 6 discrepancy classes, zero crash-amnesty, anti-flood priority truncation, and 5-level epistemic severity lattice (`SPEC-C3-001`–`006`) | `v0.1-draft` (`RFC-0009`) |

---

## Published RFCs (`rfcs/`)

See [`rfcs/README.md`](rfcs/README.md) for the full amendment index:

- [`RFC-0001`](rfcs/0001-jcs-resource-exhaustion-limits.md) — JCS Resource-Exhaustion Limits (V1 Stage 1)
- [`RFC-0002`](rfcs/0002-regular-file-symlink-policy-and-ndjson-ceiling.md) — Regular-File/Symlink Policy & 64 MiB NDJSON Ceiling (V1 Stage 1 Gate Closure)
- [`RFC-0003`](rfcs/0003-durable-containment-and-supervisor-persistence.md) — Durable Containment & Supervisor Persistence (V1 Stage 2)
- [`RFC-0004`](rfcs/0004-independent-recovery-verifier-refusal-matrix.md) — Independent Recovery Verifier Refusal Matrix (V1 Stage 3)
- [`RFC-0005`](rfcs/0005-key-custody-assurance-rotation-and-revocation.md) — Key Custody Assurance Tiers, Rotation & Terminal Revocation (V1 Stage 4)
- [`RFC-0006`](rfcs/0006-runtime-adapter-independence-and-orchestrator.md) — Runtime Adapter Independence & `acdcr` Orchestrator (V1 Stage 5)
- [`RFC-0007`](rfcs/0007-class1-end-to-end-containment-proof.md) — Class 1 End-to-End Containment Proof (V1 Stage 6)
- [`RFC-0008`](rfcs/0008-third-runtime-transport-independence.md) — Third-Runtime Transport Independence (V1 Stage 7)
- [`RFC-0009`](rfcs/0009-class3-cross-plane-telemetry-reconciliation.md) — Class 3 Cross-Plane Telemetry Reconciliation & Emulation (V1 Stage 8)
- [`RFC-0010`](rfcs/0010-live-runtime-streaming-broker-and-class2-persistent-state.md) — Live Runtime Wrapper, Streaming Broker & Class 2 Persistent-State Containment (V2.0)

---

## Schemas & Conformance Corpus (`105` Static Vectors + `5` Tree-Hash Vectors)

### V2 (`v0.2-draft`)
- [`schemas/v0.2-draft/acdcr-evidence-bundle.schema.json`](schemas/v0.2-draft/acdcr-evidence-bundle.schema.json) — Machine-readable JSON Schema covering all 9 additive V2 event types, `(session_id, slot_id, agent_id)` envelopes, and `blobs/sha256/` references.
- [`conformance/v0.2/`](conformance/v0.2/):
  - [`vectors_manifest.json`](conformance/v0.2/vectors_manifest.json) & [`bundles/`](conformance/v0.2/bundles/) — **`33`** positive and negative V2 vectors (`4` positive + `29` negative covering mixed-version refusal, Phase C cross-record invariants, Phase E trust-domain separation, `K + 1` crash-window refusal, `UNKNOWN` write refusal, symlink/hex64/SHA-256 blob checks, and Restricted-JCS strictness).
  - [`tree_hash_vectors.jcs.json`](conformance/v0.2/tree_hash_vectors.jcs.json) — **`5`** canonical `ACDCR-TREE-V2\x00` directory-hash vectors.
  - [`traceability_matrix.json`](conformance/v0.2/traceability_matrix.json) — **`22/22`** `RFC-0010` / `ACDCR-SPEC-11..12` requirement-to-vector traceability.

### V1 (`v0.1-draft` — Frozen)
- [`schemas/v0.1-draft/acdcr-evidence-bundle.schema.json`](schemas/v0.1-draft/acdcr-evidence-bundle.schema.json) — Frozen V1 JSON Schema definitions.
- [`conformance/v0.1/`](conformance/v0.1/):
  - [`vectors_manifest.json`](conformance/v0.1/vectors_manifest.json) & [`bundles/`](conformance/v0.1/bundles/) — **`72`** positive and negative V1 vectors (`72/72` differential parity).
  - [`traceability_matrix.json`](conformance/v0.1/traceability_matrix.json) & [`stage2_runtime_traceability.json`](conformance/v0.1/stage2_runtime_traceability.json) through [`stage8_runtime_traceability.json`](conformance/v0.1/stage8_runtime_traceability.json).
  - [`emulation/`](conformance/v0.1/emulation/) — Reference Class 1 emulation bundles.

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
