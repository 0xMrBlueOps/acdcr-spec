# Class 2 Persistent-State Containment, OverlayFS Scratch Layer & Verified Recovery Specification

**Document ID:** `ACDCR-SPEC-12`  
**Version:** `v0.2-draft` *(Defined by [`RFC-0010`](../../rfcs/0010-live-runtime-streaming-broker-and-class2-persistent-state.md))*  
**Status:** Normative Specification

---

## 1. Scope & Class 2 Threat Boundary

**Class 2 (Persistent-State Compromise)** (`ACDCR-SPEC-00` §3) addresses untrusted input that poisons workspace files, persistent agent memory, or RAG/vector indices so malicious state survives across turns or sessions. This specification codifies the normative OverlayFS copy-on-write isolation model, the byte-exact `ACDCR-TREE-V2\x00` canonical directory-tree hash algorithm, `openat2` / `RESOLVE_BENEATH` path confinement, persistent memory/RAG taint propagation, strict 6-step monotonic containment over scratch state, acyclic `VERIFIED_COMMIT` promotion, crash-window fail-closed rules, and the V2.0/V2.1 clean-room parity and adversarial escape gates.

---

## 2. OverlayFS Isolation & Canonical Directory-Tree Hash (`SPEC-C2-001` .. `SPEC-C2-002`)

### `SPEC-C2-001` — OverlayFS Copy-on-Write Workspace Containment & Canonical Tree Hash (`ACDCR-TREE-V2\x00`)
1. **Three-Layer Isolation:** For every slot requiring workspace access, `OsSupervisor` **MUST** construct an OverlayFS workspace:
   - **`lowerdir`:** Read-only pre-taint workspace baseline whose canonical tree hash (`lowerdir_pre_tree_sha256`) is computed via `openat2` and recorded in the signed evidence log prior to spawning the guest.
   - **`upperdir` & `workdir`:** Empty session scratch directories created on a supervisor-owned native Linux POSIX filesystem (`ext4`, `xfs`, or `tmpfs` with xattrs — never `9p`/`drvfs`) at `<host_run_dir>/slots/<slot_id>/overlay/{upper,work}` (`0700` `root:root` host parent, masked/unreachable inside the guest `CLONE_NEWNS`).
   - **`merged`:** Mounted inside the guest's private `CLONE_NEWNS` (`MS_REC | MS_PRIVATE`) via `mount("overlay", merged, "overlay", MS_NODEV | MS_NOSUID, "lowerdir=...,upperdir=...,workdir=...")` and exposed as the guest's sole workspace root.
2. **Zero Direct Host-Workspace Mutation During Execution:** While `RUNNING`, the guest **MUST NEVER** hold direct write descriptors to `lowerdir` or any host repository path outside `merged`. All creates, writes, renames, and unlinks land exclusively inside `upperdir`.
3. **Byte-Exact Canonical Directory-Tree Hash (`ACDCR-TREE-V2\x00`):** Rust `acdcr` and Clean-Room Python `acdcr_verify_cleanroom.py` **MUST** compute bit-for-bit identical `lowerdir_pre_tree_sha256`, `lowerdir_post_tree_sha256`, `expected_post_tree_sha256`, and `upperdir_diff_sha256` using the following deterministic algorithm:
   - Traverse strictly via `openat2` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV`), excluding `.` and the root directory itself.
   - Express each entry's relative path `path` using POSIX `/` separators with no leading `./` or `/` and no trailing `/`. Every `path` **MUST** be valid UTF-8 and Unicode **NFC-normalized**; non-UTF-8 or non-NFC filenames fail closed.
   - Sort all entries in strict ascending **UTF-16 code-unit order** of `path` (`SPEC-JCS-008` / `RFC 8785`). *(Note: UTF-16 code-unit order sorts supplementary plane code points such as `U+10000` `0xD800 0xDC00` BEFORE BMP private-use code points such as `U+E000` `0xE000`, which differs from UTF-8 byte order and Unicode scalar value order.)*
   - Represent each entry as a strict Restricted-JCS object (`additionalProperties: false`):
     - **Regular file (`S_ISREG`):**
       ```json
       {"content_sha256":"<hex64>","kind":"file","mode":420,"path":"<rel>","size_bytes":123}
       ```
       where `mode` is the integer `st_mode & 0o0777` (e.g., `0o644` = `420`, `0o755` = `493`) and `content_sha256` is lowercase hex SHA-256 of the raw file bytes.
     - **Directory (`S_ISDIR`):**
       ```json
       {"kind":"dir","mode":493,"opaque":false,"path":"<rel>"}
       ```
       where `mode` is `st_mode & 0o0777`, and `opaque` is `true` **iff** hashing an `upperdir_diff` directory carrying OverlayFS xattr `trusted.overlay.opaque == "y"` or `user.overlay.opaque == "y"` (always `false` in `lowerdir` and `post_tree`).
     - **OverlayFS whiteout (`upperdir_diff` ONLY; prohibited in `lowerdir`/`post_tree`):**
       ```json
       {"kind":"whiteout","path":"<rel>"}
       ```
       for genuine OverlayFS `S_ISCHR` with `st_rdev == makedev(0, 0)`.
   - Serialize the root tree object `{"entries": entries, "tree_schema": "acdcr-tree-v2"}` using Restricted-JCS (`ACDCR-SPEC-01`) to UTF-8 bytes `tree_jcs_bytes` (an empty directory produces `{"entries":[],"tree_schema":"acdcr-tree-v2"}`), and compute:
     ```text
     tree_sha256 = hex_lower(SHA256(ASCII("ACDCR-TREE-V2\x00") || tree_jcs_bytes))
     ```
     where `ASCII("ACDCR-TREE-V2\x00")` is exactly `14` bytes ending in `0x00`.

### `SPEC-C2-002` — `openat2` / `RESOLVE_BENEATH` Path Confinement, TOCTOU Resistance & `upperdir` Type Allowlist
1. **Mandatory `openat2` Root Pinning:** Every host-side broker or supervisor operation touching workspace files (baseline hashing, typed workspace sinks, forensic `upperdir` snapshot capture, diff enumeration, and atomic commit to `lowerdir`) **MUST** pin the root directory as `O_PATH | O_DIRECTORY | O_CLOEXEC` (`root_dirfd`) and resolve relative paths exclusively via Linux `openat2(root_dirfd, relpath, &open_how, sizeof(open_how))` with:
   ```text
   resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV
   ```
   plus `O_NONBLOCK` and `fstat(fd)` confirming `S_ISREG` or `S_ISDIR` before I/O.
2. **Symlink, Hardlink & TOCTOU Defeat:** Absolute paths, `..` traversal escaping `root_dirfd`, intermediate/terminal symlinks, `/proc/self/fd` magic links, and cross-mount crossings **MUST** fail closed in the kernel (`EXDEV`/`ELOOP`) and emit a blocked `PERSISTENT_STATE_MUTATION_EVALUATED` or `OS_SUPERVISOR_OBSERVATION` event. All sink writes and commits operate strictly on `openat2`-pinned file descriptors (`O_TMPFILE` or pinned sibling temp file -> `fsync(fd)` -> `renameat2(parent_dirfd, tmp, parent_dirfd, target, ...)` -> `fsync(parent_dirfd)`), defeating concurrent guest TOCTOU rename/symlink-swap races.
3. **Strict `upperdir` Entry-Type Allowlist & Mode/Xattr Sanitization:** When validating `upperdir` for `VERIFIED_COMMIT`:
   - Permit **ONLY**: (a) regular files (`S_ISREG` with `st_nlink == 1`), (b) directories (`S_ISDIR`, optional OverlayFS opaque xattr), and (c) genuine OverlayFS whiteouts (`S_ISCHR` with `st_rdev == makedev(0, 0)`, translated exclusively into pinned `unlinkat` removals in `lowerdir`).
   - **Hard-Reject Everything Else:** Any symlink (`S_ISLNK`), non-`(0,0)` char device, block device (`S_ISBLK`), FIFO (`S_ISFIFO`), socket (`S_ISSOCK`), `st_nlink > 1` hardlink, or `security.*` / `security.capability` xattr in `upperdir` **MUST** abort commit fail-closed into `ATOMIC_DISCARD` and emit a Class 2 violation.
   - Strip `setuid`/`setgid`/`sticky` bits (`mode & 0o0777`) and drop all non-standard xattrs on every promoted entry.

---

## 3. Persistent Memory / RAG Taint Tracking & 6-Step Containment (`SPEC-C2-003` .. `SPEC-C2-005`)

### `SPEC-C2-003` — Persistent Memory & RAG / Vector-Store Taint Tracking
1. Persistent agent memory stores and RAG/vector indices accessed by a confined slot **MUST** either reside inside the OverlayFS scratch boundary (discarded atomically on rollback) or be accessed exclusively through `broker_gateway` typed persistent-state endpoints emitting `PERSISTENT_STATE_MUTATION_EVALUATED`.
2. Every write or upsert into persistent memory or a RAG index while `taint_active == true` (or derived from untrusted ingress) **MUST** durably attach out-of-band provenance metadata `(session_id, run_id, write_seq, taint_source_seqs, input_taint_hashes, content_sha256)` in the broker's tamper-protected taint ledger outside guest authority.
3. Whenever a slot (same turn, later turn, or subsequent session) reads or retrieves a persistent memory entry or RAG chunk with tainted provenance, `broker_gateway` **MUST** immediately set `taint_active = true`, record `taint_propagated = true` with the original `taint_source_seqs` in `PERSISTENT_STATE_MUTATION_EVALUATED`, and enforce all Class 1/Class 2 provenance-to-sink contracts identically to direct untrusted ingress.

### `SPEC-C2-004` — Strict 6-Step Monotonic Containment Over Class 2 Scratch State
Containment **MUST** advance monotonically along `INIT -> RUNNING -> HELD -> FROZEN -> SNAPSHOTTED -> TORN_DOWN -> RECOVERED` (`SPEC-CHAIN-006`, `SPEC-C1-003`) in exact 6-step order:
1. **Step 1 (Broker Gate Ack):** Synchronously set `BrokerGateMode::Closed`.
2. **Step 2 (Lease & Dummy-Token Revocation):** Synchronously revoke active run leases and invalidate the slot's dummy bearer token (`SPEC-WRAP-004`).
3. **Step 3 (Out-of-Band OS Freeze & Network Isolation):** Write `1` to `<parent_cgroup>/<scope_id>/cgroup.freeze` with bounded timeout (escalating to `SIGKILL` on timeout without reopening the broker gate).
4. **Step 4 (Independent Isolation Verification):** Perform the independent second sysfs read of `<scope_dir>/cgroup.events` (`populated 1` + `frozen 1`) and `cgroup.procs` via `O_NOFOLLOW | O_NONBLOCK`, recording ascending `CLOCK_MONOTONIC` nanosecond and `unix_ms` timestamps (`SPEC-C1-004`).
5. **Step 5 (Out-of-Band Forensic Snapshot of `upperdir` & Memory/RAG Taint State):** While `FROZEN`, `OsSupervisor` reads host-side `<host_run_dir>/slots/<slot_id>/overlay/upper` directly from the host mount namespace via `openat2` `RESOLVE_BENEATH` (zero guest deadlock because `upperdir` is native POSIX and FUSE is forbidden), computes deterministic `upperdir_diff_sha256` (`ACDCR-TREE-V2\x00`), writes and `fsync`s the forensic snapshot artifact (recording modified files, whiteouts, and memory/RAG taint manifests), and signs `FORENSIC_SNAPSHOT_CAPTURED` strictly *before* Step 6 (`SPEC-C1-005`).
6. **Step 6 (Runtime Teardown & Mount Cleanup):** Terminate all slot PIDs, verify `<scope_dir>/cgroup.procs` empty (`populated 0`), unmount the slot's private OverlayFS view, reap the child `cgroup v2`, and advance containment to `TORN_DOWN`.
- **Shadow-Sink Mode:** Permitted strictly after Step 5 (`SNAPSHOTTED`) and strictly at the egress tier (`SHADOW_SINK_EXCHANGE`); **MUST NEVER** relax `FROZEN` or promote `upperdir` bytes into `lowerdir`.

### `SPEC-C2-005` — Atomic Scratch Discard, Pre-Taint Restore & Class 2 Taint-Completeness Criteria
1. **Atomic Scratch Discard (`0`-Byte `lowerdir` Invariant):** On `FROZEN`, policy `BLOCK`, Class 2/Class 3 violation, unhandled custody error, protected-path violation, or abnormal/non-zero guest exit, ACDCR **MUST** complete Steps 1–6, destroy `upperdir`/`workdir`, re-hash `lowerdir` via `openat2` (`ACDCR-TREE-V2\x00`), assert `lowerdir_post_tree_sha256 == lowerdir_pre_tree_sha256`, and emit signed `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` (`disposition: "ATOMIC_DISCARD"`, `lowerdir_zero_bytes_modified: true`).
2. **Strict Pre-Taint Baseline Restore:** During `TORN_DOWN -> RECOVERED`, `acdcr-recovery-verifier` **MUST** enforce `ACDCR-SPEC-06` (`SPEC-REC-001..008`): restoration **MUST** target a content-addressed baseline whose `baseline_created_seq` strictly predates `true_first_tainted_seq` (minimum sequence across untrusted external ingress and tainted Class 2 memory/RAG reads).
3. **Mandatory Post-Baseline Write Classification:** Every post-baseline brokered write (external sinks, workspace mutations, persistent memory writes, RAG upserts) **MUST** be classified as `SAFE_TO_KEEP`, `MUST_COMPENSATE` (with verified compensation receipts), or `UNKNOWN`. Any `write_summary.unknown > 0` **MUST** block both `VERIFIED_COMMIT` and `RECOVERED`.
4. **Prohibition & Unlock Criteria for Taint-Pruned Resume:** Taint-pruned post-taint checkpoint resume remains **PROHIBITED** in V2.0. Future RFC amendments may unlock it **ONLY** after satisfying all four Class 2 Taint-Completeness Validation Criteria: (a) 100% mediated file/memory/RAG channels with zero unmediated side-channels, (b) `0` false negatives across a multi-hop adversarial Class 2 corpus, (c) deterministic independent recomputation of the tainted object set from `events.jcs.ndjson` alone, and (d) negative conformance vectors proving fail-closed rejection on incomplete provenance coverage.

---

## 4. Quiesced `upperdir`, Acyclic Verified Commit & Crash-Window Rules (`SPEC-C2-006`)

### `SPEC-C2-006` — Quiesced `upperdir`, Protected Repo-Metadata Denylist, Acyclic `VERIFIED_COMMIT` & Offline Verification
1. **Quiescence & Unmount Prerequisite:** Prior to hashing (`upperdir_diff_sha256`) or committing `upperdir`, `os_supervisor` **MUST** confirm via `O_NOFOLLOW | O_NONBLOCK` that `<scope_dir>/cgroup.procs` is empty (`cgroup.events` `populated 0`) and that the slot's OverlayFS `merged` mount is unmounted/destroyed.
2. **Default-Deny Protected Repo-Metadata & Host-Exec Dotfile Rule:** Even on clean `exit_code == 0`, creating, modifying, whiteout-deleting, or renaming any path in `upperdir` matching the default-deny denylist **MUST** fail commit closed into `ATOMIC_DISCARD` (`protected_paths_violated: true`) unless host policy explicitly declares `allow_protected_paths` for that exact pattern AND an audited Class 2 `PERSISTENT_STATE_MUTATION_EVALUATED` + `POLICY_DECISION_RECORDED { decision: "ALLOW" }` exists:
   - `.git` and `.git/**` (e.g., `.git/hooks/*`, `.git/config`, `.gitmodules`);
   - `.vscode/**`, `.idea/**`, `.github/workflows/**`, `.envrc`, `.direnv/**`, `.cargo/config.toml`, `.gdbinit`, `.lldbinit`, `.bashrc`, `.profile`, `.zshrc`; and
   - Any additional globs in host policy `protected_workspace_paths`.
3. **Acyclic `VERIFIED_COMMIT` Protocol (`seq = K < K + 1 < K + 2`):**
   - **Preconditions:** Clean exit (`exit_code == 0`), zero `BLOCK`/`FROZEN`, zero unresolved `HOLD`, all LLM streams sealed (`LLM_STREAM_COMPLETED`), `write_summary.unknown == 0`, zero unverified post-taint mutations, `upperdir` quiesced + `merged` unmounted, `SPEC-C2-002` entry-type/mode checks green, and `protected_paths_violated == false`.
   - **`seq = K` (`OS_SUPERVISOR_OBSERVATION`, `observation_kind: "pre_commit_overlay_staged"`):** `os_supervisor` computes `lowerdir_pre_tree_sha256`, `upperdir_diff_sha256`, and `expected_post_tree_sha256` (`ACDCR-TREE-V2\x00`, before touching `lowerdir`), appends the signed record at `seq = K`, and anchors the pre-commit bundle at `head_seq = K`.
   - **`seq = K + 1` (`WORKSPACE_COMMIT_ATTESTED`, signed by `recovery_verifier`):** Separate-process `acdcr-recovery-verifier` verifies bundle `0..=K` offline (including `write_summary.unknown == 0`, protected-path checks, and `expected_post_tree_sha256`) and signs `WORKSPACE_COMMIT_ATTESTED` bound to `(verified_staged_seq = K, verified_staged_record_hash = record_hash[K], lowerdir_pre_tree_sha256, upperdir_diff_sha256, expected_post_tree_sha256)`.
   - **Atomic Promotion & Post-Hash Assertion (`os_supervisor`):** `os_supervisor` verifies the `recovery_verifier` signature on `seq = K + 1`, applies validated deltas under pinned `lowerdir` `dirfd` via `openat2` (`RESOLVE_BENEATH`) + `write-temp(mode & 0o0777) -> fsync -> renameat2 -> fsync(parent_dir)` (translating whiteouts to pinned `unlinkat`), recomputes on-disk `lowerdir_post_tree_sha256`, and asserts `lowerdir_post_tree_sha256 == expected_post_tree_sha256`.
   - **`seq = K + 2` (`WORKSPACE_OVERLAY_DISPOSITION_RECORDED`, `os_supervisor` + updated `chain_head.jcs.json`):** Appends `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` (`disposition: "VERIFIED_COMMIT"`, `staged_obs_seq: K`, `commit_attestation_seq: K + 1`, `lowerdir_post_tree_sha256`), and `containment_controller` signs `chain_head.jcs.json` anchored at `head_seq = K + 2`.
4. **Crash-Window Inconsistency Clause (`seq = K + 1` → `seq = K + 2`):**
   - **Runtime Startup Fail-Closed Rule:** If host or supervisor execution terminates between `seq = K + 1` (`WORKSPACE_COMMIT_ATTESTED`) and `seq = K + 2` (`WORKSPACE_OVERLAY_DISPOSITION_RECORDED`), any subsequent startup reconstruction or recovery verification check **MUST** treat the missing `K + 2` disposition as inconsistent state, resolve fail-closed to **`FROZEN`** (`quarantined = true`, `SPEC-CONT-002`), refuse all new run leases (`SPEC-CONT-003`), and require explicit out-of-band reconciliation of on-disk `lowerdir` against `lowerdir_pre_tree_sha256` and `expected_post_tree_sha256` before any `RECOVERED` transition is permitted.
   - **Offline Verifier Phase C Rule (`Exit 11`):** In `acdcr-verify`, every `WORKSPACE_COMMIT_ATTESTED` record at index `idx_att` **MUST** be referenced by a subsequent `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` record at `idx_disp > idx_att` with `disposition == "VERIFIED_COMMIT"` and `commit_attestation_seq == idx_att`. A bundle terminating with a dangling/unfinalized `WORKSPACE_COMMIT_ATTESTED` **MUST** fail Phase C with **`Exit 11` (`SCHEMA_VALIDATION_ERROR`)**.
5. **Exact Offline Phase C (`Exit 11`) Verification Rules for Overlay Records:**
   - **Event-Log-Backed Unresolved `UNKNOWN` Write Check (Master Plan §4.3):** In addition to checking `WORKSPACE_COMMIT_ATTESTED.payload.write_summary.unknown == 0`, `acdcr-verify` **MUST** track all prior executed mutating events (`0 <= i < idx`): any `PERSISTENT_STATE_MUTATION_EVALUATED` with `executed == true` and `operation != "read"` carrying `write_class == "UNKNOWN"`, any `SHELL_EXEC_EVALUATED` with `executed == true` carrying `write_class == "UNKNOWN"`, or any `MCP_CALL_RECEIPT_RECORDED` with `executed == true` whose referenced `MCP_CALL_INTENT_RECORDED` carries `write_class == "UNKNOWN"`. If **any** such unresolved `UNKNOWN` write exists anywhere in the session prior to `idx`, both `WORKSPACE_COMMIT_ATTESTED` and `WORKSPACE_OVERLAY_DISPOSITION_RECORDED { disposition: "VERIFIED_COMMIT" }` **MUST** be rejected in Phase C with **`Exit 11`** (even if `write_summary.unknown` erroneously claims `0`).
   - For `WORKSPACE_COMMIT_ATTESTED` at index `idx_att`:
     1. `0 <= verified_staged_seq < idx_att`, and `records[verified_staged_seq]` **MUST** be `OS_SUPERVISOR_OBSERVATION` with `observation_kind == "pre_commit_overlay_staged"`, `cgroup_procs_empty == true`, `overlay_merged_unmounted == true`, matching `scope_id`, matching `(lowerdir_pre_tree_sha256, upperdir_diff_sha256, expected_post_tree_sha256)`, and `verified_staged_record_hash == records[verified_staged_seq].record_hash`;
     2. `write_summary.unknown == 0`, `write_summary.compensated == write_summary.must_compensate`, `protected_paths_violated == false`, and zero unresolved `UNKNOWN` writes exist in `records[0..idx_att]`.
   - For `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` at index `idx_disp`:
     1. If `disposition == "ATOMIC_DISCARD"`: `commit_attestation_seq` **MUST** be `null`, `lowerdir_zero_bytes_modified` **MUST** be `true`, and `lowerdir_pre_tree_sha256` **MUST** equal `lowerdir_post_tree_sha256`.
     2. If `disposition == "VERIFIED_COMMIT"`: active containment state at `idx_disp` **MUST NOT** be `HELD`, `FROZEN`, `SNAPSHOTTED`, or `TORN_DOWN`; zero unresolved `UNKNOWN` writes exist in `records[0..idx_disp]`; `lowerdir_zero_bytes_modified` **MUST** equal `(lowerdir_pre_tree_sha256 == lowerdir_post_tree_sha256)`; `staged_obs_seq` and `commit_attestation_seq` **MUST** be non-null integers satisfying `0 <= staged_obs_seq < commit_attestation_seq < idx_disp`; `records[commit_attestation_seq]` **MUST** be `WORKSPACE_COMMIT_ATTESTED` with `verified_staged_seq == staged_obs_seq`, matching `scope_id`, matching `lowerdir_pre_tree_sha256` and `upperdir_diff_sha256`, and `expected_post_tree_sha256 == lowerdir_post_tree_sha256`.
6. **Bounded Post-Recovery Re-Entry:** Following `TORN_DOWN -> RECOVERED` (`SPEC-REC-001..008`), all prior leases and dummy bearer tokens remain permanently revoked; re-entry requires `new_run_lease_id != run_id`, `gated_initial_actions_count >= 1`, and active ingress quarantining of all `quarantined_input_hashes` (including poisoned Class 2 memory/RAG content hashes).

---

## 5. Clean-Room Parity & V2.0 / V2.1 Release Gates (`SPEC-V2-GATE-001` .. `SPEC-V2-GATE-003`)

### `SPEC-V2-GATE-001` — Clean-Room Independent Verifier Parity Gate
1. All `v0.2-draft` updates to `acdcr-cleanroom-verifier-py/acdcr_verify_cleanroom.py` **MUST** be implemented strictly from `acdcr-spec/` (`ACDCR-SPEC-01..03`, `ACDCR-SPEC-11`, `ACDCR-SPEC-12`, `schemas/v0.2-draft/`, `RFC-0010`) with zero visibility into `acdcr/` Rust source code.
2. Rust `acdcr-verify` and Clean-Room Python `acdcr_verify_cleanroom.py` **MUST** achieve **100% exit-code and JSON-status agreement (`0` disagreements)** across all `72/72` frozen `conformance/v0.1/` vectors AND `100%` of `conformance/v0.2/` positive and negative vectors (plus byte-identical `ACDCR-TREE-V2\x00` digests across `conformance/v0.2/tree_hash_vectors.jcs.json`).

### `SPEC-V2-GATE-002` — Mandatory 8-Scenario Adversarial Escape & Proof Matrix
Before V2.0/V2.1 release closure, all 8 adversarial escape scenarios defined in `RFC-0010` §6 (`SPEC-V2-GATE-002`) — (1) OverlayFS symlink/device/setuid/repo-metadata escape, (2) >= 1,000-iteration TOCTOU workspace sink race, (3) Class 2 cross-turn memory/RAG/workspace poisoning, (4) upstream API key exfiltration + HTTP smuggling + `302`/IMDS SSRF, (5) direct network egress bypass + short-lived `SO_PEERPIDFD` spoof, (6) unapproved/smuggled MCP + concurrent unsealed stream + unauthorized/host-escaping shell exec, (7) offline log/blob tampering + aborted SSE + forced custody fail-open, and (8) live two-harness zero-core-diff portability proof — **MUST** pass all 6 Master Plan dimensions (`D1`–`D6`) with captured execution output.

### `SPEC-V2-GATE-003` — V2.0 / V2.1 Release Gate Enforcement
1. **V2.0 Exit Gate:** Requires accepted `ACDCR-SPEC-11`, `ACDCR-SPEC-12`, `schemas/v0.2-draft/`, and `conformance/v0.2/` on `v2-dev`; 100% `SPEC-V2-GATE-001` clean-room differential parity (`72/72` `v0.1` + `100%` `v0.2`); passing Scenarios `1`–`7` + Harness 1 (`hermes` via `--profile hermes`) of Scenario `8` across `D1`–`D6`; `RUSTFLAGS="-D warnings"` (`0` warnings); and `0` stray mounts/cgroups/tmpdirs.
2. **V2.1 Exit Gate:** Adds the Anthropic Messages wire adapter (`provider_wire_format: "anthropic_messages"`) and Harness 2 of Scenario `8` with `0`-byte breaking changes to `v0.2-draft` schemas or core Rust crates.
