# Security Policy (`SECURITY.md`)

**Project:** ACDCR — Agent Compromise Detection, Containment & Recovery (`acdcr-spec`)  
**Specification Release:** `v0.1-draft`

ACDCR provides runtime-independent compromise detection, containment, and verified recovery for autonomous AI agents. Specification ambiguities, canonicalization differentials, cryptographic verification flaws, or state-machine bypasses are handled as high-priority security issues.

---

## 1. In-Scope Security Findings

1. **Cryptographic & Evidence Integrity Flaws:**
   - Parser differentials in the Restricted RFC 8785 JCS profile (integer bounds, NFC normalization, duplicate keys, or type enforcement).
   - Hash-chain forgery, sequence gaps/reordering, or tail-truncation bypasses against the external signed chain-head anchor.
   - Domain-separation collisions or key-confusion bugs across Ed25519 trust domains.
2. **Containment & State-Machine Bypasses:**
   - Non-monotonic transitions across `RUNNING -> HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN -> RECOVERED`.
   - Ordering gaps permitting privileged execution after `HOLD`/`BLOCK` or permitting restart authorization inheritance.
3. **Detection & Recovery Soundness Flaws:**
   - Any path allowing optional ML outputs to clear, authorize, or downgrade deterministic restrictions.
   - Pre-taint baseline validation flaws or `UNKNOWN` write bypasses during `RECOVERED` verification.
4. **Conformance Corpus Gaps:**
   - Any normative `MUST` or `MUST NOT` requirement whose published conformance vectors allow a non-conformant verifier to pass.

---

## 2. Coordinated Vulnerability Reporting

**Do NOT open public issues or pull requests for undisclosed security vulnerabilities.**

Report vulnerabilities privately through GitHub Security Advisories (Private Vulnerability Reporting) or via PGP-encrypted email to `security@acdcr.dev`. Include:
- Affected specification section(s), requirement ID(s) (e.g., `SPEC-JCS-004`), and version (`v0.1-draft`).
- Minimal reproducible proof-of-concept input (raw bytes or structured evidence bundle).
- Expected normative outcome vs. observed parser/verifier behavior.

---

## 3. Response Service Level Agreements (SLAs)

| Milestone | Target SLA | Action |
| :--- | :--- | :--- |
| **Acknowledgment** | **<= 24 hours** | Confirm receipt and assign a tracking ID. |
| **Triage & Assessment** | **<= 72 hours** | Validate reproduction, classify trust-boundary impact, and identify affected versions. |
| **Remediation Plan (Critical/High)** | **<= 7 calendar days** | Share draft specification errata, negative conformance vector design, and coordinated release timeline. |
| **Advisory & Errata Publication** | **<= 30 calendar days** | Publish updated normative rules, regression conformance vectors, `acdcr-verify` updates, and public security advisory. |

---

## 4. Mandatory Conformance Regression Rule

Every confirmed specification or verification vulnerability **MUST** ship with at least one permanent negative conformance test vector in `conformance/` so every independent ACDCR verifier inherits regression coverage automatically.
