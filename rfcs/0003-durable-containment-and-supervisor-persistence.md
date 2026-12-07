# RFC-0003: Durable Out-of-Band Containment Persistence, Epoch-Bound Execution Leases, and Signed OS Supervisor Spawn Grants

- **RFC ID:** `RFC-0003`
- **Introduces:** `ACDCR-SPEC-05` (`specs/v0.1-draft/05-durable-containment-and-os-supervision.md`, `v0.1-draft`)
- **Stage 1 Freeze Compatibility:** Zero changes to `ACDCR-SPEC-01`, `ACDCR-SPEC-02`, `ACDCR-SPEC-03`, `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, or any `v0.1-draft+a2` offline evidence bundle / Restricted-JCS canonicalization semantics.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Threat Model

During Phase 2 adversarial review of `acdcr-recovery-verifier` (`ContainmentController`), `acdcr-broker` (`AcdcrBroker`), and `acdcr-supervisor` (`OsSupervisor`), nine concrete durability and crash-persistence gaps were identified:

1. **Unverified Last-Line State Ledger (`Gap C1`):** `ContainmentController::resolve_persisted_state_fail_closed` read only `lines().last()` via `fs::read` without verifying Ed25519 signatures, hash-chain continuity, `agent_id` binding, or an external state head anchor—allowing forged trailing JSON or tail truncation to revert `FROZEN` back to `RUNNING`.
2. **Missing `fsync` & Partial-Containment Crash Recovery (`Gap C2`):** Durable state appends lacked `fsync` durability and atomic head replacement, and crashes mid-containment (`HELD` / `FROZEN` / `SNAPSHOTTED` prior to `TORN_DOWN`) lacked deterministic fail-closed reconciliation.
3. **In-Memory-Only Broker Quarantine (`Gap B1`):** `AcdcrBroker::quarantined_agent_ids` and `active_leases` existed only in process RAM and were lost across daemon restarts unless hydrated from cryptographically verified durable containment state.
4. **Unbounded Lease Lifetime & Missing Epoch Binding (`Gap B2`):** `RunLeaseRecord` had no wall-clock expiration (`expires_at_unix_ms`) and no `containment_epoch` binding to invalidate pre-crash leases across restarts.
5. **Missing Broker Reconstruction Gate (`Gap B3`):** `AcdcrBroker::issue_run_lease` could open `BrokerGateMode::Open` without proof of verified durable containment reconstruction.
6. **Agent Termination Mid-Attack / Mid-Containment Race (`Gap S1`):** If an agent process terminated (`SIGKILL`, crash, or `seccomp` kill) during an attack or between Step 3 (`cgroup.freeze`) and Step 4 (`verify_isolation_independently`), `/proc/<pid>/ns/net` returned `ENOENT` and aborted containment mid-flight instead of completing fail-closed forensic recording and `TORN_DOWN`.
7. **Orphan Cgroup Survival Across Supervisor Crash (`Gap S2`):** Restarting `OsSupervisor` on an existing `parent_cgroup` did not enumerate, immediately freeze (`cgroup.freeze = 1`), and reap surviving child scopes (`agent-scope-*`) from a crashed prior supervisor instance.
8. **Unsigned OS Spawn Boundary (`Gap S3`):** `OsSupervisor::spawn_confined_agent_worker` did not verify a cryptographically signed `SupervisorSpawnGrant` from `containment_controller`, relying solely on caller discipline.
9. **Incomplete Self-Test Negative Fault Coverage (`Gap S4`):** Individual fail-closed failure branches of the startup self-test (`cgroup.freeze`, `CLONE_NEWNET`, `seccomp` filter) lacked deterministic fault-injection verification.

---

## 2. Normative Summary (`ACDCR-SPEC-05`)

`ACDCR-SPEC-05` establishes ten normative host-enforcement requirements (`SPEC-CONT-001`..`005` and `SPEC-SUP-001`..`005`):

- **`SPEC-CONT-001`:** Hash-chained, domain-separated Ed25519-signed `containment_ledger.jcs.ndjson` (`fsync` on append) paired with `containment_head.jcs.json` updated strictly via atomic **`write-temp -> fsync(temp) -> rename -> fsync(parent_dir)`**, verified on read with `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` bounded ingestion.
- **`SPEC-CONT-002`:** Full-chain `0..=head_seq` startup reconstruction; missing state for a registered agent, corrupted JSON, invalid signatures, broken `prev_state_hash`, non-monotonic transitions, tail truncation, unanchored appends, or interrupted partial containment (`HELD`, `FROZEN`, `SNAPSHOTTED`) resolve fail-closed to **`FROZEN`** (`quarantined = true`).
- **`SPEC-CONT-003`:** Mandatory restart execution & quarantine gate across both `broker_gateway` and `os_supervisor`; no execution or lease issuance until verified state reconstruction confirms clean `INIT` or post-attestation `RECOVERED` under a fresh `containment_epoch`.
- **`SPEC-CONT-004`:** Time-bounded (`expires_at_unix_ms`) and `containment_epoch`-bound execution leases; stale pre-crash epochs and expired leases fail closed immediately.
- **`SPEC-CONT-005`:** Crash-resilient 6-step containment completion when the agent PID exits mid-attack/mid-containment or when resuming interrupted partial containment after supervisor/controller crash.
- **`SPEC-SUP-001`:** Fail-closed startup self-test verifying `cgroup v2`, `cgroup.freeze` `1 -> frozen=1 -> 0` round-trip, `CLONE_NEWNET`, and `seccomp` `DEFAULT EPERM` (`socket` and `ptrace` blocked; `eBPF` strictly optional).
- **`SPEC-SUP-002`:** Supervisor-owned parent `cgroup v2` and unprivileged worker confinement (`uid/gid 65534`, dropped groups, isolated `netns`, `seccomp` deny-by-default) preventing agent modification of `cgroup.freeze` or `cgroup.procs`.
- **`SPEC-SUP-003`:** Freeze-first orphan child-cgroup sweep (`cgroup.freeze = 1` -> bounded wait/kill -> teardown) during supervisor startup/restart before any worker spawn is permitted.
- **`SPEC-SUP-004`:** Bounded-timeout `cgroup.freeze` escalating to `SIGKILL` without opening the broker gate.
- **`SPEC-SUP-005`:** Cryptographically signed `SupervisorSpawnGrant` (`"ACDCR-SPAWN-GRANT-V1\x00"`, signed by `containment_controller` and verified by `os_supervisor` against the trusted `containment_controller` Ed25519 public key) required at the OS process-spawn boundary.
