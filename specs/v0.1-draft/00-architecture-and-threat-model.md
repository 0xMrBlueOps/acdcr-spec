# ACDCR Architecture, Dual-Plane Threat Model & V1/V2 Roadmap

**Document ID:** `ACDCR-SPEC-00`  
**Version:** `v0.1-draft`  
**Status:** Normative Architecture & Roadmap

---

## 1. Discipline Definition

**ACDCR (Agent Compromise Detection, Containment & Recovery)** defines security guarantees for autonomous AI agent systems after preventative controls fail or runtime trust is degraded.

Unlike preventative prompt guardrails or host-only endpoint monitors, ACDCR defines **agent compromise** formally by **post-compromise trust invalidation and mandatory containment/recovery obligations**, independent of the initial attack vector.

---

## 2. Out-of-Band Trust Model

An ACDCR deployment separates authority across isolated trust domains:

1. **Untrusted Execution Zone:**
   - **Agent Runtime:** Treated as untrusted. Enforcement **MUST NOT** depend on agent cooperation or framework-internal hooks.
   - **Read-Only Runtime Adapter:** Optional, separately built telemetry observer (Python/TypeScript) with zero enforcement authority. Treated as untrusted during suspected compromise.
2. **Single-Node Trusted Enforcement Core (`Apache-2.0`, Zero External Service Dependency):**
   - **`policy_authority`:** Issues bounded run leases, task-scoped provenance-to-sink capability contracts, and out-of-band ruleset bindings.
   - **`broker_gateway`:** Mediates MCP tool invocations, LLM API requests (recording prompt assembly as Class 1 evidence), and typed external action sinks; brokers scoped credentials so raw secrets never enter the agent runtime.
   - **`os_supervisor`:** Owns a parent `cgroup v2` hierarchy outside the agent's modifiable scope; enforces `seccomp` deny-by-default baselines, `cgroup.freeze`, and `netns` isolation on Linux containers (`WSL2` is used solely as a local dev/test runner, never the production deployment claim). Runs a startup self-test verifying `cgroup v2` delegation and freezer permissions and **fails closed** on failure. `eBPF` is an optional feature-detected enhancement never required for baseline enforcement or deterministic test parity.
   - **`detection_engine`:** Authoritative deterministic invariant, taint-tracking, and cross-plane reconciliation engine (`BLOCK` / `HOLD`), paired with an optional strictly tightening ML channel (`ESCALATE` only—never `CLEAR`, never authorizing prohibited actions, never downgrading restrictions).
   - **`containment_controller`:** Enforces the monotonic state machine (`RUNNING -> HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN -> RECOVERED`) and maintains out-of-band signed state and external chain-head anchors.
3. **Off-Host / Hardware-Sealed Verification Authority:**
   - **`recovery_verifier`:** Separate process and off-host or hardware-sealed Ed25519 signing key (`off_host_sealed == true`) exclusively authorized to attest `RECOVERED`.
   - **`acdcr-verify`:** Standalone zero-network offline CLI validating evidence bundles, Restricted-JCS canonicalization, SHA-256 chains, domain-separated Ed25519 signatures, external chain-head anchors, and recovery attestations.

---

## 3. Canonical Dual-Plane Compromise Model & Accountable Roadmap

| Class | Plane | Threat Scope | Target Milestone & Emulation Scope |
| :--- | :--- | :--- | :--- |
| **Class 1** | Cognitive & Capability | Goal/intent hijacking, injected tool-result manipulation, and confused-deputy unauthorized tool-call divergence | **V1 Emulation:** Deterministic seed scenarios testing injected tool outputs, prompt-assembly recording at the LLM API proxy, taint-to-sink violations, and unauthorized tool divergence. |
| **Class 2** | Persistent State | Persistent memory, RAG index, and workspace taint/poisoning surviving across turns or sessions | **V2 Milestone:** Persistent-state taint tracking completeness proofs, snapshot taint auditing, and taint-pruned checkpoint resume optimization. |
| **Class 3** | Execution & Telemetry | Controlled runtime interference, execution-boundary escape attempts, and OS/gateway-vs-adapter telemetry discrepancies | **V1 Emulation:** Deterministic seed scenarios testing suppressed/forged adapter telemetry vs. independent `os_supervisor` / `broker_gateway` observations and boundary violation attempts. |
| **Class 4** | Multi-Agent / Swarm | Lateral contagion across orchestrators, sub-agents, and shared context channels | **V2 Milestone:** Cross-agent taint propagation schemas, swarm quarantine coordination, and delegated lease revocation cascades. |

### Mandatory Six-Dimension Scenario Scoring
Every V1 and V2 threat-emulation scenario **MUST** evaluate and score:
1. Independent Compromise Detection
2. Monotonic Out-of-Band Containment
3. Cryptographic Evidence Integrity & Replayability
4. Synchronous Authorization & Lease Revocation
5. Restart Persistence (Quarantine Survives Runtime Restart)
6. Independently Verified Recovery

### Deferred V2 Wire & Cryptographic Roadmap
- Binary Protobuf deterministic wire envelopes and Merkle-tree evidence commitments.
- COSE (`RFC 9052`) / CBOR signed envelopes and direct TPM 2.0 / HSM hardware attestation bindings.
- Taint-pruned checkpoint resume (unlocked only after Class 2 emulation validates taint completeness).

---

## 4. Monotonic Containment & Ordering Summary

Containment states advance strictly forward:
`INIT -> RUNNING -> HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN -> RECOVERED`

(`RUNNING` may transition directly to `FROZEN` on `BLOCK`, cross-plane discrepancy, or unknown/missing/inconsistent state.)

Mandatory containment ordering before teardown:
1. Fail-closed `broker_gateway` authorization gate acknowledgment.
2. Synchronous credential lease revocation.
3. Out-of-band `os_supervisor` freeze and `netns` isolation (bounded timeout escalating to termination without opening the authorization gate).
4. Independent isolation verification.
5. Signed, hashed forensic snapshot captured outside the agent.
6. Runtime teardown (optional egress-only shadow-sink mode permitted strictly after step 5, logged in canonical evidence, never relaxing `FROZEN`).

---

## 5. Independent Recovery Verification Summary

Transition from `TORN_DOWN` to `RECOVERED` requires a signed `RECOVERY_ATTESTATION` from `recovery_verifier` proving:
1. Restoration from a content-addressed baseline hash predating the first tainted ingress (checkpoints postdating first tainted ingress are rejected).
2. Complete classification of all post-baseline brokered writes into `SAFE_TO_KEEP`, `MUST_COMPENSATE` (compensated), or `UNKNOWN` (`UNKNOWN > 0` blocks recovery).
3. Prior leases revoked; re-entry bound to a fresh run-lease lineage with bounded scope and the first `N >= 1` actions gated.
4. Triggering untrusted input hashes quarantined at `broker_gateway`.
5. Binding to the verified external chain-head anchor of a single evidence bundle.
