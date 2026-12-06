# Governance & Specification Process (`GOVERNANCE.md`)

**Project:** ACDCR — Agent Compromise Detection, Containment & Recovery  
**Repository:** `acdcr-spec`

---

## 1. Governing Principle

> **Code may lag the specification, but code must never lead or silently redefine it.**

`acdcr-spec` is the authoritative normative definition of **ACDCR**. All implementations—including the Rust `acdcr` single-node stack, `acdcr-verify`, read-only runtime adapters, and commercial fleet extensions—are subordinate to this specification. No implementation crate or commercial product may silently alter public evidence schemas, weaken single-node guarantees, or introduce undocumented verification behavior.

---

## 2. Normative Requirements & Conformance Rules

1. Uppercase modal keywords (`MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`, `MAY`, `OPTIONAL`) carry normative weight per IETF BCP 14 (`RFC 2119` / `RFC 8174`).
2. **1:N Requirement-to-Vector Mandate:** Every normative `MUST` and `MUST NOT` rule has a unique stable ID (e.g., `SPEC-JCS-001`) and **MUST** be committed together with at least one positive or negative conformance vector in `conformance/` recorded in `traceability_matrix.json`.
3. **Independent Verification Gate:** Before advancing out of draft or unlocking downstream implementation phases, at least two independent verifiers written in distinct programming languages—one built clean-room strictly from the normative specification—must reach 100% agreement across all positive and negative conformance vectors.

---

## 3. Versioning Policy

- **`v0.x-draft`:** Pre-freeze specification drafts (`v0.1-draft`). Normative changes land atomically alongside updated conformance vectors via public RFCs.
- **`v1.0.0-rc.N`:** Frozen candidates undergoing clean-room independent verifier validation and third-runtime swap verification.
- **`vMAJOR.MINOR.PATCH`:**
  - `PATCH`: Clarifications and additional negative vectors tightening edge cases without breaking valid bundles.
  - `MINOR`: Backward-compatible optional extensions preserving existing verifier determinism.
  - `MAJOR`: Wire-format or cryptographic suite additions (e.g., V2 Protobuf/Merkle bundles, COSE/TPM envelopes, Class 2 taint-pruned resume, Class 4 multi-agent contagion schemas).

---

## 4. Public RFC Workflow

Normative proposals follow a four-stage lifecycle in `rfcs/NNNN-slug.md`:
1. **`DRAFT`:** Specifies motivation, trust-boundary analysis, `SPEC-*` requirement diffs, and conformance vectors.
2. **`REVIEW`:** Minimum 14-calendar-day public review window (expedited only for coordinated security disclosures under `SECURITY.md`).
3. **`VERIFY`:** Differential execution across independent verifiers confirming zero specification ambiguity.
4. **`ACCEPTED` / `REJECTED`:** Editorial sign-off recorded in the RFC metadata prior to merging.

---

## 5. Single-Node Completeness & Commercial Non-Interference

1. Single-node ACDCR (Broker, OS Supervisor, Deterministic Detector, Independent Recovery Verifier, Evidence Store, and `acdcr-verify`) operates completely on one host under `Apache-2.0` without license keys, subscriptions, or vendor cloud services.
2. Commercial multi-node orchestration and enterprise governance layers **MUST NOT** alter canonical schemas, restrict offline `acdcr-verify` execution, or weaken single-node security invariants.

---

## 6. Roadmap Toward Neutral Governance

- **Phase A (`v0.1-draft` – `v1.0`):** Founding Editors stewardship with public RFCs, Apache-2.0 licensing, and DCO sign-off.
- **Phase B (`v1.x`):** Multi-organization Technical Steering Committee (TSC) spanning independent verifier authors, runtime maintainers, and security researchers (<= 50% voting share for any single vendor).
- **Phase C (`v2.0+`):** Chartering within a vendor-neutral open-source foundation with formal IP, antitrust, and conformance stewardship.
