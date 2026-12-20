# `acdcr-spec` — ACDCR Normative Specification & Conformance Suite

**Version:** `v0.1-draft` (V1 Freeze: `v0.1-draft+a2` JCS/CLI, `v0.1-draft+a1` Custody, `RFC-0001`–`RFC-0009`, `ACDCR-SPEC-00`–`10`)  
**Milestone Status:** `8/8` Adversarial Validation & Security Hardening Stages `PASSED` (`72/72` static differential verifier parity)  
**License:** `Apache-2.0` (`LICENSE`)

**ACDCR (Agent Compromise Detection, Containment & Recovery)** defines a runtime-independent security discipline for autonomous AI agents grounded in out-of-band detection, monotonic containment, cryptographic evidence integrity, and independently verified recovery.

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

---

## Normative Specifications (`specs/v0.1-draft/`)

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

- [`RFC-0001`](rfcs/0001-jcs-resource-exhaustion-limits.md) — JCS Resource-Exhaustion Limits (Stage 1)
- [`RFC-0002`](rfcs/0002-regular-file-symlink-policy-and-ndjson-ceiling.md) — Regular-File/Symlink Policy & 64 MiB NDJSON Ceiling (Stage 1 Gate Closure)
- [`RFC-0003`](rfcs/0003-durable-containment-and-supervisor-persistence.md) — Durable Containment & Supervisor Persistence (Stage 2)
- [`RFC-0004`](rfcs/0004-independent-recovery-verifier-refusal-matrix.md) — Independent Recovery Verifier Refusal Matrix (Stage 3)
- [`RFC-0005`](rfcs/0005-key-custody-assurance-rotation-and-revocation.md) — Key Custody Assurance Tiers, Rotation & Terminal Revocation (Stage 4)
- [`RFC-0006`](rfcs/0006-runtime-adapter-independence-and-orchestrator.md) — Runtime Adapter Independence & `acdcr` Orchestrator (Stage 5)
- [`RFC-0007`](rfcs/0007-class1-end-to-end-containment-proof.md) — Class 1 End-to-End Containment Proof (Stage 6)
- [`RFC-0008`](rfcs/0008-third-runtime-transport-independence.md) — Third-Runtime Transport Independence (Stage 7)
- [`RFC-0009`](rfcs/0009-class3-cross-plane-telemetry-reconciliation.md) — Class 3 Cross-Plane Telemetry Reconciliation & Emulation (Stage 8)

---

## Schemas & Conformance Corpus

- [`schemas/v0.1-draft/acdcr-evidence-bundle.schema.json`](schemas/v0.1-draft/acdcr-evidence-bundle.schema.json) — Machine-readable JSON Schema definitions for events, chain-head anchors, trust-store manifests, and evidence bundles.
- [`conformance/v0.1/`](conformance/v0.1/):
  - [`vectors_manifest.json`](conformance/v0.1/vectors_manifest.json) & [`bundles/`](conformance/v0.1/bundles/) — `72` positive and negative offline verification vectors (`72/72` differential parity between Rust `acdcr-verify` and Clean-Room Python `acdcr_verify_cleanroom.py`).
  - [`traceability_matrix.json`](conformance/v0.1/traceability_matrix.json) — Phase 1 / Stage 1 requirement-to-vector traceability.
  - Runtime & Adversarial Stage Traceability Manifests:
    - [`stage2_runtime_traceability.json`](conformance/v0.1/stage2_runtime_traceability.json) (`ACDCR-SPEC-05`)
    - [`stage3_runtime_traceability.json`](conformance/v0.1/stage3_runtime_traceability.json) (`ACDCR-SPEC-06`)
    - [`stage4_runtime_traceability.json`](conformance/v0.1/stage4_runtime_traceability.json) (`ACDCR-SPEC-04 v0.1-draft+a1`)
    - [`stage5_runtime_traceability.json`](conformance/v0.1/stage5_runtime_traceability.json) (`ACDCR-SPEC-07`)
    - [`stage6_runtime_traceability.json`](conformance/v0.1/stage6_runtime_traceability.json) (`ACDCR-SPEC-08`)
    - [`stage7_runtime_traceability.json`](conformance/v0.1/stage7_runtime_traceability.json) (`ACDCR-SPEC-09`)
    - [`stage8_runtime_traceability.json`](conformance/v0.1/stage8_runtime_traceability.json) (`ACDCR-SPEC-10`)
  - [`emulation/`](conformance/v0.1/emulation/) — Reference Class 1 emulation bundles (`class1-ref-agent-bundle/`, `class1-openai-agents-bundle/`).

---

## Governance & Policies

[`LICENSE`](LICENSE) | [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
