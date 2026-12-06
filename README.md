# `acdcr-spec` — ACDCR Normative Specification & Conformance Suite

**Version:** `v0.1-draft`  
**License:** `Apache-2.0` (`LICENSE`)

**ACDCR (Agent Compromise Detection, Containment & Recovery)** defines a runtime-independent security discipline for autonomous AI agents grounded in out-of-band detection, monotonic containment, cryptographic evidence integrity, and independently verified recovery.

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

---

## Repository Structure

- [`specs/v0.1-draft/`](specs/v0.1-draft/)
  - `00-architecture-and-threat-model.md` — Dual-Plane Compromise Model (Classes 1–4), V1/V2 emulation roadmap, trust boundaries, detection, containment, and recovery invariants.
  - `01-restricted-jcs-profile.md` — Normative Restricted RFC 8785 JCS canonicalization rules (`SPEC-JCS-*`).
  - `02-evidence-chain-and-anchor.md` — Monotonic SHA-256 hash-chained evidence schema, domain-separated Ed25519 signatures, and external signed chain-head anchor (`SPEC-CHAIN-*`, `SPEC-SIG-*`, `SPEC-ANCHOR-*`).
  - `03-acdcr-verify-cli.md` — Normative offline verification rules, CLI interface, and deterministic exit/error codes for `acdcr-verify` (`SPEC-CLI-*`).
- [`schemas/v0.1-draft/`](schemas/v0.1-draft/) — Machine-readable JSON Schema definitions for events, chain-head anchors, trust-store manifests, and evidence bundles.
- [`conformance/v0.1/`](conformance/v0.1/) — Positive and negative conformance vectors + `traceability_matrix.json` mapping every normative `MUST` / `MUST NOT` rule to executable test cases.
- [`GOVERNANCE.md`](GOVERNANCE.md) | [`SECURITY.md`](SECURITY.md) | [`TRADEMARK.md`](TRADEMARK.md) | [`CONTRIBUTING.md`](CONTRIBUTING.md)
