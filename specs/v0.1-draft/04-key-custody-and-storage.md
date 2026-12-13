# Key Custody Topology, Assurance Classification, Rotation & Revocation Specification

**Document ID:** `ACDCR-SPEC-04`  
**Version:** `v0.1-draft+a1` (`RFC-0005`)  
**Wire `spec_version` Compatibility:** `"acdcr-spec/v0.1-draft"` (zero changes to `ACDCR-SPEC-01..03`, `05`, `06`)  
**Status:** Normative Specification

---

## 1. Custody Separation & Epistemic Honesty Principle

An ACDCR deployment **MUST** enforce cryptographic key separation across **six distinct Ed25519 signing key instances** bound 1:1 to the **six normative `trust_domain`s** and partitioned across **five isolated OS custodian principals** (with zero access from the untrusted `acdcr-agent` principal).

Furthermore, an ACDCR deployment **MUST** distinguish implemented OS/filesystem custody boundaries from hardware-backed (TPM/HSM) or physically off-host signing boundaries. A Linux mount namespace, chroot, or separate host directory on the same kernel **does not** establish off-host or hardware-backed security and **MUST NOT** be claimed as such.

---

## 2. Complete Key Instance Inventory (6 Key Instances Across 6 Trust Domains & 5 Custodians)

The table and per-instance attributes below distinguish **cryptographic key instances** (`6` baseline active instances, rotating to `*-02`, `*-03`, ... across epochs) from **trust domains** (`6`) and **OS custodian principals** (`5` enforcement principals + `1` untrusted agent principal):

| Instance # | Baseline `key_id` | `trust_domain` | Exclusive Custodian (`UID:GID`) | Private-Key Storage Path | Reference `custody_assurance_tier` |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1a** | `key-policy-01` | `policy_authority` | `acdcr-cp:acdcr-cp` | `/var/lib/acdcr/custody/control-plane/policy_authority.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`) |
| **1b** | `key-containment-01` | `containment_controller` | `acdcr-cp:acdcr-cp` | `/var/lib/acdcr/custody/control-plane/containment_controller.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`) |
| **2** | `key-broker-01` | `broker_gateway` | `acdcr-broker:acdcr-broker` | `/var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`) |
| **3** | `key-supervisor-01` | `os_supervisor` | `acdcr-supervisor:acdcr-supervisor` | `/var/lib/acdcr/custody/supervisor/os_supervisor.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`) |
| **4** | `key-detector-01` | `detection_engine` | `acdcr-detector:acdcr-detector` | `/var/lib/acdcr/custody/detector/detection_engine.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`) |
| **5** | `key-recovery-sealed-01` | `recovery_verifier` | `acdcr-verifier:acdcr-verifier` | `/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed` | `LOCAL_POSIX_UID_ISOLATED` (`hardware_backed: false`, `genuinely_off_host: false`; logically separated outside `/var/lib/acdcr/`) |

*(In addition to the 6 online workload domain keys above, `custody_registry.jcs.json` is signed by a distinct out-of-band operator **`custody_authority`** Ed25519 key whose private seed is never held by any of the 5 runtime daemons or `acdcr-agent`, preventing any compromised daemon from un-revoking itself or forging registry rollbacks.)*

### Mandatory 12-Attribute Specification Per Key Instance

1. **Instance 1a — Policy Authority Signing Key (`key-policy-01` -> `key-policy-02`...):**
   - **Key identifier:** `key-policy-<gen>` (baseline `key-policy-01`).
   - **Cryptographic purpose:** Authenticates run-lease issuance, task capability-contract bindings, and optional policy-anchored chain heads.
   - **Trust domain:** `"policy_authority"`.
   - **Signing authority:** `RUN_LEASE_ISSUED` and `CAPABILITY_CONTRACT_BOUND` (`ACDCR-EVENT-SIG-V1\0policy_authority\0`), plus `chain_head.jcs.json` when `anchor_trust_domain == "policy_authority"`.
   - **Verification authority:** Offline `acdcr-verify` / `acdcr_verify_cleanroom.py` and `acdcr-recovery-verifier` (`verify_bundle_inputs`).
   - **Private-key storage:** `/var/lib/acdcr/custody/control-plane/policy_authority.ed25519.seed` (rotated seeds stored versioned inside `/var/lib/acdcr/custody/control-plane/`).
   - **Exclusive custodian:** `acdcr-cp:acdcr-cp` (distinct Ed25519 seed from `containment_controller` per `SPEC-SIG-003(2)`).
   - **Access permissions:** Parent dir `0700` (`mode & 0o077 == 0`), seed `0400` (`mode & 0o077 == 0`), non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`).
   - **Rotation procedure:** Mint fresh non-weak 32-byte seed `key-policy-<N+1>`, advance `custody_registry.jcs.json` (`registry_seq + 1`) marking `key-policy-<N>` `"RETIRED"` (`valid_until_epoch = E`) and `key-policy-<N+1>` `"ACTIVE"` (`valid_from_epoch = E + 1`).
   - **Revocation procedure:** Operator `custody_authority` issues `registry_seq + 1` setting `status: "REVOKED"`, `revoked_at_unix_ms`, `revoked_at_epoch`, and `revocation_reason`, and shreds/removes the compromised seed.
   - **Historical verification behavior:** `"RETIRED"` keys remain in archive/multi-epoch `trust_store.jcs.json` so pre-rotation bundles verify `Exit 0`; `"REVOKED"` keys are excluded from active post-revocation operational `trust_store.jcs.json` exports (`Exit 13`).
   - **Compromise response:** Immediately freeze active runs (`FROZEN`), revoke all active leases issued under the compromised epoch, publish terminal `"REVOKED"` registry update, provision fresh `key-policy-<N+1>`, and require verified recovery before resuming execution.

2. **Instance 1b — Containment Controller Signing Key (`key-containment-01` -> `key-containment-02`...):**
   - **Key identifier:** `key-containment-<gen>` (baseline `key-containment-01`).
   - **Cryptographic purpose:** Signs monotonic containment transitions, durable containment ledger & head anchors, `SupervisorSpawnGrant`s, and bundle chain-head anchors.
   - **Trust domain:** `"containment_controller"`.
   - **Signing authority:** `CONTAINMENT_STATE_TRANSITION` (`ACDCR-EVENT-SIG-V1\0containment_controller\0`), `containment_ledger.jcs.ndjson` (`ACDCR-CONTAINMENT-STATE-V1\0`), `containment_head.jcs.json` (`ACDCR-CONTAINMENT-HEAD-V1\0`), `SupervisorSpawnGrant` (`ACDCR-SPAWN-GRANT-V1\0`), and `chain_head.jcs.json` (`ACDCR-ANCHOR-SIG-V1\0containment_controller\0`).
   - **Verification authority:** `ContainmentController` startup reconstruction, `OsSupervisor::spawn_confined_agent_worker`, `acdcr-recovery-verifier`, and offline `acdcr-verify`.
   - **Private-key storage:** `/var/lib/acdcr/custody/control-plane/containment_controller.ed25519.seed`.
   - **Exclusive custodian:** `acdcr-cp:acdcr-cp` (strictly distinct keypair from `policy_authority`).
   - **Access permissions:** Parent dir `0700`, seed `0400`, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`).
   - **Rotation procedure:** At epoch boundary `E -> E + 1` (`RECOVERED`), retire `key-containment-<N>` (`valid_until_epoch = E`) and activate `key-containment-<N+1>` (`valid_from_epoch = E + 1`) via `registry_seq + 1`; update `OsSupervisor` and `ContainmentController` keyring view.
   - **Revocation procedure:** Terminal `"REVOKED"` update in `custody_registry.jcs.json` (`registry_seq + 1`); `OsSupervisor` immediately rejects all `SupervisorSpawnGrant`s signed by the revoked key.
   - **Historical verification behavior:** `ContainmentController` reconstructs historical epochs `<= E` in `containment_ledger.jcs.ndjson` using `"RETIRED"` `key-containment-<N>` while requiring `"ACTIVE"` `key-containment-<N+1>` for epoch `>= E + 1`; offline `acdcr-verify` verifies historical bundles (`Exit 0`) via multi-key `trust_store.jcs.json`.
   - **Compromise response:** Immediate `OsSupervisor` freeze/teardown of all child cgroups, terminal key revocation, out-of-band forensic audit of `containment_ledger.jcs.ndjson` back to last pre-compromise checkpoint, fresh key rotation, and clean re-anchoring.

3. **Instance 2 — Broker / Gateway Signing Key (`key-broker-01` -> `key-broker-02`...):**
   - **Key identifier:** `key-broker-<gen>` (baseline `key-broker-01`).
   - **Cryptographic purpose:** Signs Class 1 prompt-assembly observations, MCP/sink broker evaluations, and post-snapshot shadow-sink exchanges.
   - **Trust domain:** `"broker_gateway"`.
   - **Signing authority:** `PROMPT_ASSEMBLY_RECORDED`, `BROKER_ACTION_EVALUATED`, and `SHADOW_SINK_EXCHANGE` (`ACDCR-EVENT-SIG-V1\0broker_gateway\0`).
   - **Verification authority:** `acdcr-recovery-verifier` (taint & side-effect ledger reconciliation) and offline `acdcr-verify`.
   - **Private-key storage:** `/var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed`.
   - **Exclusive custodian:** `acdcr-broker:acdcr-broker`.
   - **Access permissions:** Parent dir `0700`, seed `0400`, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`).
   - **Rotation procedure:** Retire `key-broker-<N>` at epoch boundary `E`, activate fresh `key-broker-<N+1>` for epoch `E + 1` via `registry_seq + 1`.
   - **Revocation procedure:** Terminal `"REVOKED"` update (`registry_seq + 1`); broker signing handle refuses initialization and post-revocation trust store omits revoked key.
   - **Historical verification behavior:** Pre-rotation `"RETIRED"` key verifies historical bundles (`Exit 0`); `"REVOKED"` key fails post-revocation operational `trust_store.jcs.json` (`Exit 13`).
   - **Compromise response:** Close authorization gate fail-closed (`FROZEN`), rotate all vault-scoped credentials in `AcdcrBroker`, revoke compromised broker key, audit post-baseline `side_effect_ledger`, and require full pre-taint recovery.

4. **Instance 3 — OS Execution Supervisor Signing Key (`key-supervisor-01` -> `key-supervisor-02`...):**
   - **Key identifier:** `key-supervisor-<gen>` (baseline `key-supervisor-01`).
   - **Cryptographic purpose:** Attests kernel `cgroup.freeze` / `netns` isolation observations and out-of-band forensic snapshots.
   - **Trust domain:** `"os_supervisor"`.
   - **Signing authority:** `OS_SUPERVISOR_OBSERVATION` and `FORENSIC_SNAPSHOT_CAPTURED` (`ACDCR-EVENT-SIG-V1\0os_supervisor\0`).
   - **Verification authority:** `acdcr-recovery-verifier` and offline `acdcr-verify` (plus cross-plane telemetry reconciliation in `acdcr-detector`).
   - **Private-key storage:** `/var/lib/acdcr/custody/supervisor/os_supervisor.ed25519.seed`.
   - **Exclusive custodian:** `acdcr-supervisor:acdcr-supervisor`.
   - **Access permissions:** Parent dir `0700`, seed `0400`, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`), unmounted from all child container namespaces.
   - **Rotation procedure:** Retire `key-supervisor-<N>` at epoch `E`, activate `key-supervisor-<N+1>` at epoch `E + 1` via `registry_seq + 1`.
   - **Revocation procedure:** Terminal `"REVOKED"` entry (`registry_seq + 1`), blocking `OsSupervisor` startup with the revoked seed.
   - **Historical verification behavior:** `"RETIRED"` supervisor keys remain valid for historical bundle verification (`Exit 0`); `"REVOKED"` keys fail active operational trust stores (`Exit 13`).
   - **Compromise response:** Host-level containment quarantine (`FROZEN`), kill/sweep all child cgroups, inspect host kernel integrity before provisioning replacement `key-supervisor-<N+1>`.

5. **Instance 4 — Deterministic Detection Engine Signing Key (`key-detector-01` -> `key-detector-02`...):**
   - **Key identifier:** `key-detector-<gen>` (baseline `key-detector-01`).
   - **Cryptographic purpose:** Signs deterministic `BLOCK` / `HOLD` verdicts and tightening-only `ESCALATE` ML advisories bound to `(engine_version, ruleset_hash)`.
   - **Trust domain:** `"detection_engine"`.
   - **Signing authority:** `DETECTION_VERDICT` (`ACDCR-EVENT-SIG-V1\0detection_engine\0`).
   - **Verification authority:** `ContainmentController`, `acdcr-recovery-verifier`, and offline `acdcr-verify` + deterministic verdict replay audit.
   - **Private-key storage:** `/var/lib/acdcr/custody/detector/detection_engine.ed25519.seed`.
   - **Exclusive custodian:** `acdcr-detector:acdcr-detector`.
   - **Access permissions:** Parent dir `0700`, seed `0400`, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`).
   - **Rotation procedure:** Retire `key-detector-<N>` at epoch `E`, activate `key-detector-<N+1>` at epoch `E + 1` via `registry_seq + 1`.
   - **Revocation procedure:** Terminal `"REVOKED"` entry (`registry_seq + 1`), preventing detector initialization with the compromised key.
   - **Historical verification behavior:** Historical verdicts signed by `"RETIRED"` keys verify `Exit 0` and remain deterministically replayable from `(engine_version, ruleset_hash, events)`.
   - **Compromise response:** Fail-closed `FROZEN` gate, re-verify out-of-band ruleset SHA-256 against canonical contract source, replay historical event logs deterministically to detect any suppressed/forged verdicts, and rotate to `key-detector-<N+1>`.

6. **Instance 5 — Independent Recovery Verifier Signing Key (`key-recovery-sealed-01` -> `key-recovery-sealed-02`...):**
   - **Key identifier:** `key-recovery-sealed-<gen>` (baseline `key-recovery-sealed-01`).
   - **Cryptographic purpose:** Exclusively authorizes `TORN_DOWN -> RECOVERED` transitions, broker quarantine release, in-log `RECOVERY_ATTESTATION` events, and external `recovery_attestation.jcs.json` artifacts.
   - **Trust domain:** `"recovery_verifier"`.
   - **Signing authority:** `RecoveryAuthorization` (`ACDCR-RECOVERY-AUTH-V1\0`), external `recovery_attestation.jcs.json` (`ACDCR-RECOVERY-SIG-V1\0`), in-log `RECOVERY_ATTESTATION` (`ACDCR-EVENT-SIG-V1\0recovery_verifier\0`), and optional `chain_head.jcs.json` when `anchor_trust_domain == "recovery_verifier"`.
   - **Verification authority:** `ContainmentController::complete_verified_recovery`, `AcdcrBroker::release_agent_quarantine_for_verified_recovery`, and offline `acdcr-verify` / `acdcr_verify_cleanroom.py`.
   - **Private-key storage:** `/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed` (strictly outside `/var/lib/acdcr/`; in single-node Linux/WSL2 dev deployments this is `LOCAL_POSIX_UID_ISOLATED`, **not** hardware-backed or physically off-host).
   - **Exclusive custodian:** `acdcr-verifier:acdcr-verifier`.
   - **Access permissions:** Enclave dir `0700`, seed `0400`, non-symlink regular file (`O_NOFOLLOW | O_NONBLOCK`), canonical path outside `/var/lib/acdcr/`.
   - **Rotation procedure:** Provision fresh seed `key-recovery-sealed-<N+1>` outside `/var/lib/acdcr/`, publish `registry_seq + 1` retiring `key-recovery-sealed-<N>` (`valid_until_epoch = E`) and activating `key-recovery-sealed-<N+1>` (`valid_from_epoch = E + 1`), and update pinned keyring on `ContainmentController` and `AcdcrBroker`.
   - **Revocation procedure:** Terminal `"REVOKED"` update (`registry_seq + 1`); `acdcr-recovery-verifier --custody-registry` immediately refuses `--authorize-recovery` and `--attest-bundle` with the revoked key, and `ContainmentController` / `AcdcrBroker` refuse any `RecoveryAuthorization` signed by it.
   - **Historical verification behavior:** `"RETIRED"` recovery keys remain in historical `trust_store.jcs.json` (`off_host_sealed: true` wire boolean preserved per `SPEC-CUST-002(3)`) so prior recovered bundles verify `Exit 0` offline, while `"RETIRED"` and `"REVOKED"` keys cannot authorize any new `TORN_DOWN -> RECOVERED` transition.
   - **Compromise response:** Lock all agents in `FROZEN` / `TORN_DOWN`, invalidate all unconsumed `RecoveryAuthorization` tokens, audit `consumed_recoveries.jcs.ndjson` and `recovery_ops_registry.jcs.ndjson` for unauthorized recoveries during the exposure window, provision a fresh `key-recovery-sealed-<N+1>` under clean custody, and re-verify pre-taint baselines from content-addressed storage.

### Untrusted Agent Principal (`acdcr-agent`)
- Executes as unprivileged UID/GID (`acdcr-agent` / `65534`) inside a dedicated child `cgroup v2`, isolated `netns`, and `seccomp` deny-by-default filter.
- **MUST** have zero read, write, or directory-traversal access (`EACCES`) to all 6 private key files above, to `custody_authority` private key material, to out-of-band rulesets, and to durable containment/recovery registries.

---

## 3. Normative Custody, Assurance, Rotation & Revocation Requirements

### `SPEC-CUST-001` — `6 x 6` Pairwise Non-Overlap & Universal Seed-Loader Hygiene

1. **Complete `6 x 6 = 36` Kernel Access Matrix:** Across the 6 principals `{acdcr-cp, acdcr-broker, acdcr-supervisor, acdcr-detector, acdcr-verifier, acdcr-agent}` and the 6 private key seed files `{policy_authority, containment_controller, broker_gateway, os_supervisor, detection_engine, recovery_verifier}`, an OS `open(O_RDONLY)` attempt **MUST** succeed if and only if the principal is the designated custodian in Section 2 (`6` owner reads allowed: `2` for `acdcr-cp`, `1` each for `acdcr-broker`, `acdcr-supervisor`, `acdcr-detector`, `acdcr-verifier`; `30` cross-custody and `acdcr-agent` reads rejected by the kernel with `EACCES`).
2. **Universal Non-Symlink & Mode `0o077 == 0` Seed Loading:** Key loaders for **all six `trust_domain`s** **MUST** validate before reading key bytes:
   - The parent custody directory exists, is a real non-symlink directory (`lstat`), and on POSIX has zero group/world permission bits (`(dir_mode & 0o077) == 0`);
   - The seed path is opened via `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`, has zero group/world permission bits on POSIX (`(file_mode & 0o077) == 0`), contains exactly `32` bytes (`take(33)` bounded read), and derives a canonical non-weak Ed25519 verifying key (`!vk.is_weak()`);
   - Canonical path confinement: `recovery_verifier` seeds **MUST** resolve strictly outside `<custody_root>` (`/var/lib/acdcr/`), while each host enforcement domain (`control-plane`, `broker`, `supervisor`, `detector`) **MUST** resolve strictly inside its own designated domain custody subdirectory (preventing cross-directory path substitution).
3. **Cross-Domain & Cross-Generation Key Uniqueness:** Every enrolled or loaded key instance **MUST** have a globally unique `key_id` **and** a globally unique `public_key_hex`. Reusing the same 32-byte Ed25519 seed across two different `trust_domain`s or across rotated key generations (`key-*-01` vs. `key-*-02`) **MUST** fail closed immediately.

---

### `SPEC-CUST-002` — Honest `CustodyAssuranceTier` Classification (`Zero Inflated Claims`)

1. **Closed `custody_assurance_tier` Taxonomy:** Every key entry in `custody_registry.jcs.json` and runtime key descriptors **MUST** declare one of:
   - `"LOCAL_POSIX_UID_ISOLATED"` — Key seed stored as a regular file on the local OS filesystem and isolated by POSIX UID/GID permissions (`0700`/`0400`). Requires `"hardware_backed": false` and `"genuinely_off_host": false`.
   - `"REMOTE_OFF_HOST_SIGNER"` — Private key resides exclusively on a physically separate host/network signing service and never exists on the workload host filesystem. Requires `"genuinely_off_host": true` and `"hardware_backed": false` (unless also HSM-backed).
   - `"HARDWARE_TPM_HSM_SEALED"` — Private key is non-exportable inside verified TPM 2.0 / PKCS#11 HSM hardware. Requires `"hardware_backed": true`.
2. **Fail-Closed Prohibition on Inflated Filesystem Claims:** Any attempt to load a local filesystem `.ed25519.seed` file (including from `/var/lib/acdcr-offhost-enclave/` or inside a Linux mount namespace on the same host) while claiming `"HARDWARE_TPM_HSM_SEALED"`, `"REMOTE_OFF_HOST_SIGNER"`, `"hardware_backed": true`, or `"genuinely_off_host": true` **MUST** be rejected fail-closed.
3. **Frozen `ACDCR-SPEC-02` Wire Boolean Scoping:** In `trust_store.jcs.json` (`SPEC-SIG-003(3)`), the frozen wire field `"off_host_sealed": true` on `"recovery_verifier"` entries denotes *logical separation outside `/var/lib/acdcr/` host-daemon custody (`SPEC-CUST-001(2)`)* for `v0.1-draft` wire compatibility with `acdcr-verify`, and **MUST NOT** be interpreted or reported as hardware TPM/HSM sealing or physical off-host isolation unless `custody_assurance_tier` independently verifies `"HARDWARE_TPM_HSM_SEALED"` or `"REMOTE_OFF_HOST_SIGNER"`.

---

### `SPEC-CUST-003` — Monotonic Rollback-Resistant `custody_registry.jcs.json`

1. **Canonical Schema & Out-of-Band Signature:** `custody_registry.jcs.json` is a wire-canonical Restricted-JCS object persisted via atomic `write-temp -> fsync(temp) -> rename -> fsync(parent_dir)` and read via `O_NOFOLLOW | O_NONBLOCK` bounded regular-file I/O, containing exact 7 top-level fields:
   - `"spec_version"`: `"acdcr-spec/v0.1-draft"`
   - `"registry_id"`: non-empty string
   - `"registry_seq"`: safe integer `>= 1`
   - `"updated_at_unix_ms"`: safe integer `>= 0`
   - `"signer_key_id"`: non-empty string identifying the offline/operator `custody_authority` key (whose `public_key_hex` **MUST** be distinct from all workload keys in `"keys"`)
   - `"keys"`: non-empty array of `CustodyKeyEntry` objects, each containing exact 17 fields:
     `cryptographic_purpose`, `custodian_principal`, `custody_assurance_tier`, `custody_path`, `expires_at_unix_ms`, `genuinely_off_host`, `hardware_backed`, `key_id`, `not_before_unix_ms`, `public_key_hex`, `revocation_reason`, `revoked_at_epoch`, `revoked_at_unix_ms`, `status` (`"ACTIVE" | "RETIRED" | "REVOKED"`), `trust_domain`, `valid_from_epoch`, `valid_until_epoch`
   - `"signature"`: 128-char lowercase hex Ed25519 signature (`verify_strict` + `!is_weak()`) over:
     `ASCII("ACDCR-CUSTODY-REGISTRY-V1\x00") || JCS(unsigned_registry)`
2. **Monotonic `registry_seq` Anti-Rollback Enforcement:**
   - Every mutation (key enrollment, rotation, or revocation) **MUST** increment `registry_seq` by `+1` (`next_seq == prev_seq + 1`).
   - Consumers (`CustodyRegistryVerifier`, `ContainmentController`, `AcdcrBroker`, `OsSupervisor`, `acdcr-recovery-verifier`) **MUST** track and durably persist (via atomic `fsync` high-water-mark file `custody_registry_hwm.jcs.json` where state is durable, and in memory across reloads) the highest verified `(registry_id, registry_seq)`.
   - Any registry reload or update whose `registry_id` mismatches or whose `registry_seq < last_verified_registry_seq` **MUST** fail closed immediately, preventing rollback to a pre-revocation or pre-rotation registry snapshot.

---

### `SPEC-CUST-004` — Epoch & Validity-Window Bound Signing and Rotation

1. **Active Signing Eligibility:** A key instance `K` is authorized to sign new artifacts or authorize live transitions for `(required_domain, current_epoch, now_unix_ms)` if and only if:
   - `K.trust_domain == required_domain` and `K.status == "ACTIVE"`;
   - `current_epoch >= K.valid_from_epoch` and (`K.valid_until_epoch` is `null` or `current_epoch <= K.valid_until_epoch`);
   - `K.not_before_unix_ms <= now_unix_ms < K.expires_at_unix_ms`.
2. **Single Active Key Per Domain/Epoch:** For any `(trust_domain, epoch)`, `custody_registry.jcs.json` **MUST** have at most one `"ACTIVE"` key covering `epoch` (overlapping `"ACTIVE"` keys for the same domain and epoch **MUST** be rejected).
3. **Clean Epoch Rotation:** Rotating `trust_domain` `D` at epoch `E -> E + 1` transitions the prior active key to `status: "RETIRED"`, `valid_until_epoch: E` and enrolls a fresh keypair (`new_key_id`, fresh `public_key_hex`) with `status: "ACTIVE"`, `valid_from_epoch: E + 1`, bumping `registry_seq` by `+1`.

---

### `SPEC-CUST-005` — Historical Verification Preservation Across Rotation

1. **Multi-Epoch Durable Containment Ledger Reconstruction:** When reconstructing `containment_ledger.jcs.ndjson` (`0..=head_seq`) under a `CustodyKeyRegistry`, `ContainmentController` **MUST** resolve each record `i`'s `signer_key_id` in the registry under `"containment_controller"` and verify:
   - `K.status` is `"ACTIVE"` or `"RETIRED"` (never `"REVOKED"` at or before `record.containment_epoch` / `record.timestamp_unix_ms`);
   - `record.containment_epoch >= K.valid_from_epoch` and (`K.valid_until_epoch` is `null` or `record.containment_epoch <= K.valid_until_epoch`);
   - `K.not_before_unix_ms <= record.timestamp_unix_ms < K.expires_at_unix_ms`;
   - Strict Ed25519 signature verification succeeds over `record` (and over `containment_head.jcs.json` for the head record's epoch).
   All *new* state transitions and `SupervisorSpawnGrant` mints after reconstruction **MUST** use the current epoch's `"ACTIVE"` key (`SPEC-CUST-004`).
2. **Offline `acdcr-verify` Historical Bundle Preservation:** Exporting an archive/historical `trust_store.jcs.json` from `CustodyKeyRegistry` includes all `"ACTIVE"` and non-revoked `"RETIRED"` keys, enabling unmodified `acdcr-verify` and `acdcr_verify_cleanroom.py` to verify both historical pre-rotation bundles and post-rotation bundles with `Exit 0` (`VALID`).

---

### `SPEC-CUST-006` — Irreversible Terminal `"REVOKED"` State & Compromise Response

1. **Terminal State Invariant (`REVOKED` Never Un-Revokes):** `"REVOKED"` is an **irreversible terminal lifecycle state**. Once a `key_id` **or** `public_key_hex` is recorded with `status: "REVOKED"` in any verified `custody_registry.jcs.json` (`registry_seq = S`), every subsequent registry state (`registry_seq > S`) **MUST** retain that entry as `status: "REVOKED"` with identical `(key_id, public_key_hex, trust_domain, revoked_at_epoch, revoked_at_unix_ms, revocation_reason)` and **MUST NOT** transition that `key_id` or `public_key_hex` back to `"ACTIVE"` or `"RETIRED"` or re-enroll its `public_key_hex` under another `key_id`. Any registry update or reload violating this terminal rule **MUST** fail closed.
2. **Immediate Runtime & Verifier Refusal:** A `"REVOKED"` key (`status == "REVOKED"`):
   - **MUST NOT** be loaded as an active signer in any enforcement component or `acdcr-recovery-verifier`;
   - **MUST** be rejected when verifying any `SupervisorSpawnGrant`, `RecoveryAuthorization`, or containment ledger record at `containment_epoch >= revoked_at_epoch` (or `timestamp_unix_ms >= revoked_at_unix_ms`);
   - **MUST** be excluded from active operational `trust_store.jcs.json` exports (`export_operational_trust_store_jcs`), ensuring any new bundle signed by a compromised/revoked key fails offline verification in `acdcr-verify` and `acdcr_verify_cleanroom.py` with **`Exit 13` (`SIGNATURE_OR_DOMAIN_ERROR`)**.
