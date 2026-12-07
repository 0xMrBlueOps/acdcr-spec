# Durable Containment State Persistence, Epoch Leases & OS Execution Supervision

**Document ID:** `ACDCR-SPEC-05`  
**Version:** `v0.1-draft` (`RFC-0003`)  
**Status:** Normative Host-Enforcement Specification

---

## 1. Scope & Stage 1 Compatibility Guarantee

This specification defines normative durability, crash-recovery, lease-binding, and Linux kernel supervision invariants for the single-node ACDCR enforcement stack (`containment_controller`, `broker_gateway`, and `os_supervisor`).

All offline evidence bundles emitted during nominal execution, containment, crash recovery, and verified recovery **MUST** conform without modification to `ACDCR-SPEC-01` (`v0.1-draft+a2`), `ACDCR-SPEC-02`, and `ACDCR-SPEC-03` (`v0.1-draft+a2`).

---

## 2. Durable Out-of-Band Containment Persistence (`SPEC-CONT-*`)

### `SPEC-CONT-001` — Authenticated Containment Ledger & Atomic Head Anchor

For each registered `agent_id`, `containment_controller` **MUST** persist durable state outside the agent's mount/permission scope in a dedicated directory `<state_dir>/` containing:
1. `agent_registration.jcs.json` — Durable registration marker recording `{"agent_id": string, "registered_at_unix_ms": safe_int >= 0, "spec_version": "acdcr-spec/v0.1-draft"}` written atomically before any run lease or worker spawn is ever issued for `agent_id`.
2. `containment_ledger.jcs.ndjson` — Append-only Restricted-JCS NDJSON stream (`ACDCR-SPEC-01`) where every record has exact fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"agent_id"`: non-empty string
   - `"run_id"`: non-empty string
   - `"containment_epoch"`: safe integer `>= 1`
   - `"ledger_seq"`: safe integer `>= 0` (`0, 1, 2, ...` strictly contiguous)
   - `"timestamp_unix_ms"`: safe integer `>= 0`
   - `"from_state"`: state string (`"INIT"`, `"RUNNING"`, `"HELD"`, `"FROZEN"`, `"SNAPSHOTTED"`, `"TORN_DOWN"`, `"RECOVERED"`)
   - `"to_state"`: state string
   - `"prev_state_hash"`: 64-char lowercase hex (`"0000...0000"` at `ledger_seq == 0`, else `state_hash` of `ledger_seq - 1`)
   - `"state_hash"`: `hex_lower(SHA256(ASCII("ACDCR-CONTAINMENT-RECORD-V1\x00") || JCS(unsigned_record)))`
   - `"signer_key_id"`: non-empty string identifying the trusted `containment_controller` key
   - `"signature"`: 128-char lowercase hex Ed25519 signature over `ASCII("ACDCR-CONTAINMENT-STATE-V1\x00") || ASCII(state_hash)`
3. `containment_head.jcs.json` — External signed head anchor preventing tail truncation and torn trailing writes, containing exact fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"agent_id"`: non-empty string
   - `"containment_epoch"`: safe integer `>= 1`
   - `"head_ledger_seq"`: safe integer `>= 0`
   - `"head_state"`: state string (**MUST** equal `last_record.to_state`)
   - `"head_state_hash"`: 64-char lowercase hex (**MUST** equal `last_record.state_hash`)
   - `"ledger_sha256"`: 64-char lowercase hex (`SHA-256` of raw `containment_ledger.jcs.ndjson` bytes)
   - `"updated_at_unix_ms"`: safe integer `>= 0`
   - `"signer_key_id"`: non-empty string
   - `"signature"`: 128-char lowercase hex Ed25519 signature over `ASCII("ACDCR-CONTAINMENT-HEAD-V1\x00") || JCS(unsigned_head)`

**Mandatory Durability & File-Safety Protocol:**
1. Appending to `containment_ledger.jcs.ndjson` **MUST** flush and call `fsync` (`File::sync_all`) on the ledger file descriptor (and `fsync` the parent directory upon initial file creation) *before* updating `containment_head.jcs.json`.
2. Updating `containment_head.jcs.json` **MUST** execute the strict four-step atomic replacement sequence in `<state_dir>/`:
   `write(containment_head.jcs.json.tmp.<pid>) -> fsync(temp_fd) -> rename(temp_path, containment_head.jcs.json) -> fsync(parent_dir_fd)`.
3. Reading any file in `<state_dir>/` **MUST** enforce `lstat` / `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)` and bounded `LIMIT + 1` reads (`SPEC-CLI-006` discipline).

---

### `SPEC-CONT-002` — Fail-Closed State Reconstruction Invariant

On startup or restart, `containment_controller` **MUST** reconstruct containment state from `<state_dir>/` using the trusted `containment_controller` Ed25519 verifying key:
1. If `<state_dir>/` contains no registration marker, no ledger, and no head file, the agent is an unregistered clean `INIT` target (`containment_epoch = 1`, `quarantined = false`), and `<state_dir>/agent_registration.jcs.json` **MUST** be persisted atomically before issuing any lease.
2. Once `agent_registration.jcs.json` (or any artifact in `<state_dir>/`) exists, missing `containment_ledger.jcs.ndjson` or `containment_head.jcs.json`, symlinks/non-regular files, non-canonical JCS, invalid Ed25519 signatures, wrong `signer_key_id`, `agent_id` mismatch, broken `ledger_seq` or `prev_state_hash`, `ledger_sha256` / `head_ledger_seq` / `head_state_hash` mismatch (tail truncation or unanchored append), or invalid state transitions **MUST** resolve fail-closed to **`FROZEN`** (`quarantined = true`).
3. Validated state monotonicity across a single `containment_epoch` follows `INIT(0) < RUNNING(1) < HELD(2) < FROZEN(3) < SNAPSHOTTED(4) < TORN_DOWN(5) < RECOVERED(6)`. Starting a new post-recovery run increments `containment_epoch` (`epoch' == prev_epoch + 1`) ONLY when the immediately preceding record's `to_state` was `"RECOVERED"`; any transition `RECOVERED -> RUNNING` without `containment_epoch` increment or any transition out of `RUNNING`, `HELD`, `FROZEN`, `SNAPSHOTTED`, or `TORN_DOWN` back to `RUNNING` without an intervening `RECOVERED` state **MUST** resolve fail-closed to **`FROZEN`**.
4. **Crash / Restart Interruption Rule:** If the valid reconstructed head state at startup/restart is `"RUNNING"` (unclean daemon/host crash while an agent was active), `"HELD"`, `"FROZEN"`, `"SNAPSHOTTED"`, or `"TORN_DOWN"`, reconstruction **MUST** classify the agent as **quarantined** (resolving active interrupted `"RUNNING"` / `"HELD"` / `"FROZEN"` / `"SNAPSHOTTED"` into fail-closed **`FROZEN`** containment Lock until teardown and verified recovery complete). Only clean unregistered `"INIT"` or verified `"RECOVERED"` permits fresh lease issuance on restart.

---

### `SPEC-CONT-003` — Restart Execution & Quarantine Gate

No agent **MAY** execute after process or host restart until:
1. `containment_controller` has completed cryptographic reconstruction (`SPEC-CONT-002`) for `agent_id`;
2. `AcdcrBroker` has hydrated reconstructed state (`hydrate_reconstructed_containment`), locking `quarantined_agent_ids` and keeping `BrokerGateMode::FrozenClosed` if quarantined;
3. Reconstructed state permits execution (`INIT` on initial run, or `RECOVERED` advancing `containment_epoch`), a valid new `RunLeaseRecord` has been issued, durable state has advanced to `RUNNING` (`fsync` + atomic head persisted), and `containment_controller` has signed a matching `SupervisorSpawnGrant` (`SPEC-SUP-005`).

Any restart attempt while `agent_id` is in `HELD`, `FROZEN`, `SNAPSHOTTED`, `TORN_DOWN`, crashed-from-`RUNNING`, or corrupted/missing state **MUST** be rejected fail-closed at **both** `AcdcrBroker` and `OsSupervisor`.

---

### `SPEC-CONT-004` — Epoch-Bound & Time-Bounded Execution Leases

Every execution lease issued by `AcdcrBroker` **MUST** bind:
- `lease_id` (globally unique non-empty string)
- `agent_id` and `run_id`
- `containment_epoch` (safe integer `>= 1` matching reconstructed `ContainmentController` epoch)
- `issued_at_unix_ms` and `expires_at_unix_ms` (`expires_at_unix_ms > issued_at_unix_ms`)

At every brokered entrypoint (`handle_mcp_tool_call`, `proxy_llm_completion`, `execute_typed_sink`) and at OS worker spawn (`spawn_confined_agent_worker`), the enforcement plane **MUST** verify:
1. `gate_mode == BrokerGateMode::Open` (except post-snapshot shadow-sink recording in `execute_typed_sink`);
2. `lease.revoked == false` and `agent_id` is not quarantined;
3. `lease.containment_epoch == current_containment_epoch` (invalidating all pre-crash/prior-epoch leases);
4. `now_unix_ms < lease.expires_at_unix_ms` (stale/expired leases fail closed immediately).

---

### `SPEC-CONT-005` — Crash-Resilient Six-Step Containment Completion

During `execute_six_step_containment` (or post-crash containment completion):
1. Steps 1 (`close_authorization_gate_fail_closed`) and 2 (`revoke_lease_synchronously`) execute before OS freeze/teardown so no brokered action can slip through even if OS operations encounter an already-exited process.
2. If `agent_pid` terminated prior to or during Steps 3–5 (`/proc/<pid>` absent / `ESRCH`), containment **MUST NOT** abort:
   - Any surviving processes inside `<parent_cgroup>/<scope_id>` are frozen (`cgroup.freeze = 1`) and killed;
   - `OS_SUPERVISOR_OBSERVATION` records `"agent_process_alive": false` alongside kernel `cgroup_frozen` status;
   - `FORENSIC_SNAPSHOT_CAPTURED` captures and SHA-256-hashes the deterministic post-exit cgroup/scope forensic record;
   - `<parent_cgroup>/<scope_id>` is reaped and removed, and durable state advances monotonically through `FROZEN -> SNAPSHOTTED -> TORN_DOWN`.
3. If the supervisor or controller crashes mid-containment (leaving durable state at `HELD`, `FROZEN`, or `SNAPSHOTTED`), startup reconciliation (`SPEC-CONT-002` + `SPEC-SUP-003`) **MUST** freeze and tear down any surviving OS scope while keeping the agent quarantined until independent `RECOVERED` attestation (`SPEC-REC-001`).

---

## 3. Out-of-Band OS Execution Supervision (`SPEC-SUP-*`)

### `SPEC-SUP-001` — Fail-Closed Startup Self-Test Gate

`OsSupervisor` **MUST** only be constructible through `initialize_with_self_test`, which **MUST** verify all four baseline kernel capabilities and return `Err(SelfTestFailedFailClosed)` if any check fails:
1. **Delegated `cgroup v2` Hierarchy:** `parent_cgroup` and its parent expose unified `cgroup.controllers`.
2. **Kernel Freezer Round-Trip:** Creating a transient probe cgroup `__selftest_<pid>`, writing `1\n` to `cgroup.freeze`, reading `frozen 1` from `cgroup.events`, writing `0\n`, and removing `__selftest_<pid>` all succeed.
3. **Network Namespace Isolation (`CLONE_NEWNET`):** A forked probe process succeeds at `unshare(CLONE_NEWNET)`.
4. **`seccomp` Deny-By-Default (`DEFAULT EPERM`):** Inside the probe child, `prctl(PR_SET_NO_NEW_PRIVS, 1)` + `seccomp(SECCOMP_SET_MODE_FILTER)` installs the x86_64 minimal syscall allowlist and confirms allowlisted `getpid()` succeeds while non-allowlisted `socket(AF_INET, SOCK_STREAM, 0)` and `ptrace()` both fail with `errno == EPERM`.

`eBPF` (`/sys/fs/bpf`) **MAY** be recorded as informational metadata (`ebpf_optional_present`) and **MUST NEVER** be required for startup self-test acceptance or deterministic enforcement parity.

---

### `SPEC-SUP-002` — Supervisor-Owned Parent Cgroup & Unprivileged Confinement

`OsSupervisor` **MUST** own `parent_cgroup` and each child `<parent_cgroup>/<scope_id>` outside the agent's modifiable scope. Every spawned agent worker **MUST**:
1. Enter a dedicated `CLONE_NEWNET` network namespace (loopback left `DOWN` by default for zero direct socket egress);
2. Drop supplementary groups (`setgroups(0, NULL)`) and switch to unprivileged UID/GID (`65534` / `acdcr-agent`) so write attempts to `cgroup.freeze` or `cgroup.procs` fail at the kernel VFS permission check (`EACCES`);
3. Install the `seccomp` deny-by-default BPF filter (`SECCOMP_RET_ERRNO | EPERM` for non-allowlisted syscalls, `SECCOMP_RET_KILL_PROCESS` on non-`AUDIT_ARCH_X86_64` ABI confusion) before executing agent user-space logic.

---

### `SPEC-SUP-003` — Freeze-First Orphan Scope Sweep on Supervisor Startup

Immediately after passing the startup self-test (`SPEC-SUP-001`) and **before** returning an operational `OsSupervisor` handle, `initialize_with_self_test` **MUST** scan `parent_cgroup` for any pre-existing child directories (excluding active `__selftest_*` probes) left behind by a crashed or terminated prior supervisor:
1. Write `1\n` to `<child>/cgroup.freeze` immediately so surviving processes cannot execute further instructions during cleanup;
2. Poll `cgroup.events` for `frozen 1` up to a bounded deadline (`<= 500 ms`), then send `SIGKILL` to every PID listed in `<child>/cgroup.procs`, thaw (`0\n`) to allow kernel exit reaping, remove `<child>`, and record the count and scope IDs of swept orphan cgroups in `SelfTestAttestation.orphan_scopes_swept`.
3. If any orphan child cgroup cannot be frozen, killed, and removed, `initialize_with_self_test` **MUST** fail closed (`Err(SelfTestFailedFailClosed)`).

---

### `SPEC-SUP-004` — Bounded-Timeout Freeze & Non-Blocking Escalation

`freeze_scope_bounded` **MUST** write `1\n` to `<scope_dir>/cgroup.freeze` and poll `cgroup.events` (`frozen 1`) up to `timeout_ms`. If `timeout_ms` elapses before `frozen 1` is observed (or if the target PID exited concurrently), the supervisor **MUST** escalate immediately to `SIGKILL` over all PIDs in `<scope_dir>/cgroup.procs` (and `pid` if alive) without blocking indefinitely and without relaxing `BrokerGateMode::FrozenClosed`.

---

### `SPEC-SUP-005` — Cryptographically Signed `SupervisorSpawnGrant`

`OsSupervisor` **MUST** store the trusted `containment_controller` Ed25519 verifying key (`VerifyingKey`) at initialization, and `spawn_confined_agent_worker` **MUST** require a `SupervisorSpawnGrant` containing exact canonical fields:
- `"spec_version"`: `"acdcr-spec/v0.1-draft"`
- `"agent_id"`: non-empty string
- `"run_id"`: non-empty string
- `"lease_id"`: non-empty string
- `"scope_id"`: non-empty string (**MUST** equal the requested child cgroup `scope_id`)
- `"containment_epoch"`: safe integer `>= 1`
- `"durable_state"`: `"RUNNING"` (emitted by `ContainmentController` **only** after `SPEC-CONT-002` reconstruction succeeded, non-quarantined eligibility was verified, and `"RUNNING"` was durably committed to `containment_ledger.jcs.ndjson` + atomic `containment_head.jcs.json`)
- `"issued_at_unix_ms"`: safe integer `>= 0`
- `"expires_at_unix_ms"`: safe integer (`expires_at_unix_ms > issued_at_unix_ms`)
- `"signer_key_id"`: non-empty string matching the trusted `containment_controller` key ID
- `"signature"`: 128-char lowercase hex Ed25519 signature over `ASCII("ACDCR-SPAWN-GRANT-V1\x00") || JCS(unsigned_grant)`

Before calling `fork()` or creating `<parent_cgroup>/<scope_id>`, `OsSupervisor` **MUST** verify:
1. Canonical Restricted-JCS serialization and strict non-malleable Ed25519 signature (`verify_strict` + `!is_weak()`) under the pinned `containment_controller` verifying key;
2. `grant.durable_state == "RUNNING"` and `grant.scope_id == scope_id` (and `scope_id` contains no `/` or `..` path traversal components);
3. Current wall-clock `now_unix_ms < grant.expires_at_unix_ms`.

Any forged, tampered, wrong-key, wrong-scope, non-`RUNNING`, or expired `SupervisorSpawnGrant` **MUST** be rejected fail-closed at the OS supervisor boundary (`Err(ScopeOperationFailed)`) with zero child processes spawned.
