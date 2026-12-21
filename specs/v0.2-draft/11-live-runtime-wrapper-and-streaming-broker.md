# Live Runtime Wrapper, Pluggable Streaming Broker & `v0.2-draft` Offline Verification Specification

**Document ID:** `ACDCR-SPEC-11`  
**Version:** `v0.2-draft` *(Defined by [`RFC-0010`](../../rfcs/0010-live-runtime-streaming-broker-and-class2-persistent-state.md))*  
**Status:** Normative Specification

---

## 1. Identity, Scope & Zero-Core-Harness-Coupling (`SPEC-V2-ENV-001`)

> **Governing Principle:** *Code may lag the specification, but code must never lead or silently redefine it.*

**ACDCR — Agent Compromise Detection, Containment & Recovery** is strictly an **out-of-band OS containment, tamper-evident cryptographic custody, and independently verified recovery boundary** (`ACDCR-SPEC-00` §1–§2). The canonical offline verification CLI remains **`acdcr-verify`**.

### `SPEC-V2-ENV-001` — Boundary Scope, Explicit Non-Goals & Zero-Core-Harness-Coupling
1. **Explicit Non-Goals:** ACDCR `v0.2-draft` implementations **MUST NOT** be scoped, constructed, or claimed as:
   - An agent framework, SDK, or model runtime;
   - A prompt, chain-of-thought, or multi-step workflow orchestrator; or
   - An in-process prompt-injection classifier, text-content sanitizer, or regex guardrail residing inside the untrusted agent process.
2. **Scope of `ACDCR-SPEC-11`:** This specification governs:
   - Dual-version `acdcr-verify` dispatch (`acdcr-spec/v0.1-draft` vs. `acdcr-spec/v0.2-draft`), `v0.2-draft` top-level artifact schemas, additive `EventType` authorization and payload invariants, and offline verification of content-addressed external blobs (`<bundle>/blobs/sha256/<hex64>.bin`);
   - Single-command live runtime wrapping (`acdcr run`) compiling into a 1-slot `SessionSpec` (`slot_id = "primary"`), fail-closed startup self-tests, per-slot UDS + untrusted `Child B` + `SO_PEERPIDFD`/`SO_PEERCRED` attribution, RFC 9112 anti-smuggling parsing, and host-only upstream credential isolation; and
   - The pluggable streaming LLM proxy, deterministic SSE pass-through and aborted-stream sealing, stream-vs-action serialization barrier, MCP JSON-RPC 2.0 unwrapping, typed workspace sinks, in-slot `os_supervisor`-dispatched scrubbed `shell_exec`, and replayable deterministic-first verdicts.
3. **Class 4 Deferral Boundary:** Multi-slot swarm scheduling, inter-agent message routing, cross-slot taint edges, and cascaded delegated-lease revocation are deferred to **`RFC-0011`** (`Class 4 — Multi-Agent / Swarm`). `ACDCR-SPEC-11` defines forward-compatible `session_id`, `slot_id`, and `agent_id` envelope fields so `RFC-0011` extends `v0.2-draft` without breaking any schema or verifier rule.
4. **Zero-Byte Agent-Specific Core Logic:** Core Rust crates (`acdcr/crates/*`) **MUST** contain **zero bytes** of agent-framework-specific logic (no `hermes`-specific, `openai-agents`-specific, or vendor-harness-specific branching in broker, supervisor, detector, custody, or verifier code). Harness environment variable names, endpoint wiring, and optional read-only observation hooks **MUST** live strictly in declarative `--profile <name>` configuration files and separately packaged, untrusted `acdcr-adapters/`.

---

## 2. Dual-Version Offline Verifier Dispatch & `v0.2-draft` Envelope Schemas

### `SPEC-V2-ENV-002` — Preservation of `v0.1-draft` Artifacts & Dual-Version Offline Verifier Dispatch
1. **Byte-Identical V1 Preservation:** All `v0.1-draft` artifacts (`specs/v0.1-draft/`, `schemas/v0.1-draft/`, `conformance/v0.1/` including all `72` static vectors, and `rfcs/0001..0009`) **MUST** remain unmodified (`0`-byte diff).
2. **Dual-Version `acdcr-verify` Dispatch:** Both Rust `acdcr-verify` and Clean-Room Python `acdcr_verify_cleanroom.py` **MUST** support `"spec_version": "acdcr-spec/v0.1-draft"` and `"spec_version": "acdcr-spec/v0.2-draft"` in exact `SPEC-CLI-003` Phases A–F order and exit-code precedence (`0`, `2`, `10`, `11`, `12`, `13`, `14`):
   - Verifiers **MUST** dispatch on `manifest.spec_version` in Phase C after Phase A file validation and Phase B Restricted-JCS validation:
     - When `manifest.spec_version == "acdcr-spec/v0.1-draft"`, verifiers **MUST** apply the exact frozen `v0.1-draft+a2` rules (`ACDCR-SPEC-01..03`) and **MUST** reject any `v0.2-draft` envelope field (`session_id`, `slot_id`, `workspace_disposition_sha256`) or `v0.2-draft`-only `event_type` with **`Exit 11` (`SCHEMA_VALIDATION_ERROR`)**.
     - When `manifest.spec_version == "acdcr-spec/v0.2-draft"`, every artifact in the bundle (`trust_store.jcs.json`, `manifest.jcs.json`, every `EvidenceRecord` in `events.jcs.ndjson`, `chain_head.jcs.json`, and `recovery_attestation.jcs.json` if present) **MUST** declare `"spec_version": "acdcr-spec/v0.2-draft"`. Any intra-bundle version mixing **MUST** fail closed in Phase C with **`Exit 11` (`SCHEMA_VALIDATION_ERROR`)**.
     - Any unrecognized `manifest.spec_version` **MUST** fail closed in Phase C with **`Exit 11` (`SCHEMA_VALIDATION_ERROR`)**.
3. **Preserved Cryptographic Primitives & Exact Six V1 Trust Domains:** `v0.2-draft` retains without modification:
   - Strictly lowercase hex encoding (`SPEC-SIG-001`): 64 hex chars for SHA-256 digests and Ed25519 public keys; 128 hex chars for Ed25519 signatures;
   - Canonical non-malleable `RFC 8032` Ed25519 verification (`0 <= S < L`, canonical decompression, Torsion-8 small-order rejection on all `trust_store` public keys and signature `R` points, `SPEC-SIG-002`);
   - The exact closed 6-domain V1 `TrustDomain` enum:
     1. `"policy_authority"`
     2. `"broker_gateway"`
     3. `"os_supervisor"`
     4. `"detection_engine"`
     5. `"containment_controller"`
     6. `"recovery_verifier"` (every key entry **MUST** have `"off_host_sealed": true`)
   - The exact closed 3-domain V1 `AnchorTrustDomain` enum: `"policy_authority"`, `"containment_controller"`, `"recovery_verifier"`;
   - Global `key_id` and `public_key_hex` uniqueness across `trust_store.jcs.json` (`SPEC-SIG-003`); and
   - V1 domain-separation prefixes (`"ACDCR-RECORD-V1\x00"`, `"ACDCR-EVENT-SIG-V1\x00"`, `"ACDCR-ANCHOR-SIG-V1\x00"`, `"ACDCR-RECOVERY-SIG-V1\x00"`). Because `"spec_version": "acdcr-spec/v0.2-draft"` is committed inside `unsigned_record`, `unsigned_anchor`, and `unsigned_att`, `v0.2-draft` hashes and signatures are cryptographically domain-separated from `v0.1-draft`.

### `SPEC-V2-ENV-003` — Forward-Compatible `v0.2-draft` Envelope Fields (`session_id`, `slot_id`, `agent_id`)
All `v0.2-draft` top-level JSON objects **MUST** enforce `additionalProperties: false`, non-empty NFC strings for all identifier fields, and `SafeNonNegativeInt` (`[0, 9007199254740991]`) for all `*_unix_ms` timestamps:

1. **`Manifest` (`manifest.jcs.json`, exact 7 fields):**
   - `"spec_version"`: `"acdcr-spec/v0.2-draft"`
   - `"bundle_id"`: non-empty NFC string
   - `"session_id"`: non-empty NFC string
   - `"run_id"`: non-empty NFC string
   - `"slot_id"`: non-empty NFC string (`"primary"` for single-slot `acdcr run`)
   - `"agent_id"`: non-empty NFC string
   - `"created_at_unix_ms"`: `SafeNonNegativeInt`
2. **`TrustStore` (`trust_store.jcs.json`, exact 2 fields):**
   - `"spec_version"`: `"acdcr-spec/v0.2-draft"`
   - `"keys"`: non-empty array of `TrustKey` objects (`{"key_id", "off_host_sealed", "public_key_hex", "trust_domain"}`, exact 4 fields).
3. **`EvidenceRecord` (`events.jcs.ndjson`, exact 14 fields):**
   - V1 fields (11): `"spec_version"`, `"run_id"`, `"seq"`, `"timestamp_unix_ms"`, `"trust_domain"`, `"event_type"`, `"payload"`, `"prev_hash"`, `"record_hash"`, `"signer_key_id"`, `"signature"`.
   - Added V2 envelope fields (3): `"session_id"`, `"slot_id"`, `"agent_id"` (each non-empty NFC string).
   - **`record_hash` computation:** Let `unsigned_record` be the 12-field object formed by removing `"record_hash"` and `"signature"` from `EvidenceRecord`. Serialize `unsigned_record` via Restricted-JCS to `jcs_bytes`:
     ```text
     record_hash = hex_lower(SHA256(ASCII("ACDCR-RECORD-V1\x00") || jcs_bytes))
     ```
   - **Event signature message:** Identical to `SPEC-CHAIN-005`:
     ```text
     event_sig_msg = ASCII("ACDCR-EVENT-SIG-V1\x00") || UTF8(trust_domain) || BYTE(0x00) || ASCII(record_hash)
     ```
4. **`ChainHeadAnchor` (`chain_head.jcs.json`, exact 11 fields):**
   - V1 fields (10): `"spec_version"`, `"bundle_id"`, `"run_id"`, `"head_seq"`, `"head_record_hash"`, `"event_log_sha256"`, `"anchored_at_unix_ms"`, `"anchor_trust_domain"`, `"signer_key_id"`, `"signature"`.
   - Added V2 field (1): `"session_id"` (non-empty NFC string).
   - **Anchor signature message:** Let `unsigned_anchor` be the 10-field object formed by removing `"signature"`:
     ```text
     anchor_sig_msg = ASCII("ACDCR-ANCHOR-SIG-V1\x00") || UTF8(anchor_trust_domain) || BYTE(0x00) || RestrictedJCS(unsigned_anchor)
     ```
5. **`RecoveryAttestation` (`recovery_attestation.jcs.json`, exact 19 fields):**
   - V1 fields (16): `"spec_version"`, `"bundle_id"`, `"run_id"`, `"verified_head_seq"`, `"verified_head_record_hash"`, `"restored_baseline_hash"`, `"baseline_created_seq"`, `"first_tainted_seq"`, `"write_summary"`, `"prior_leases_revoked"`, `"new_run_lease_id"`, `"gated_initial_actions_count"`, `"quarantined_input_hashes"`, `"attested_at_unix_ms"`, `"signer_key_id"`, `"signature"`.
   - Added V2 fields (3): `"session_id"` (non-empty NFC string), `"slot_id"` (non-empty NFC string), `"workspace_disposition_sha256"` (`hex64`, binding `lowerdir_post_tree_sha256`).
   - **Recovery signature message:** Let `unsigned_att` be the 18-field object formed by removing `"signature"`:
     ```text
     recovery_sig_msg = ASCII("ACDCR-RECOVERY-SIG-V1\x00") || RestrictedJCS(unsigned_att)
     ```

### `SPEC-V2-ENV-004` — Restricted-JCS Discipline, Content-Addressed Blobs & Offline Blob Verification
1. **Restricted-JCS Bounds:** Every JSON/NDJSON file in a `v0.2-draft` bundle **MUST** satisfy `SPEC-JCS-001` through `SPEC-JCS-017` (`MAX_CONTAINER_DEPTH = 64`, `MAX_ENCODED_DOC_BYTES = 1 MiB`, `MAX_ENCODED_NDJSON_BYTES = 64 MiB`, `MAX_NDJSON_RECORDS = 65,536`, `MAX_STRING_UTF8_BYTES = 64 KiB`, `MAX_OBJECT_MEMBERS = 1,024`, `MAX_ARRAY_ELEMENTS = 4,096`, `MAX_TOTAL_NODES = 16,384`, `SafeInt` `[-9007199254740991, +9007199254740991]`, zero floats/exponents/`-0`, reject-on-deviation Unicode NFC, zero duplicate keys, UTF-16 key ordering).
2. **No Raw Float-Bearing Upstream JSON in Evidence Payloads:** Upstream LLM and MCP payloads **MUST NOT** be embedded verbatim inside `EvidenceRecord.payload`. Exact raw bytes **MUST** be committed via lowercase 64-hex `SHA-256` digests (`request_body_sha256`, `stream_raw_sha256`, `forwarded_to_guest_sha256`, `arguments_raw_sha256`, `result_raw_sha256`), and every metric **MUST** be a `SafeNonNegativeInt` (or `SafeInt` for `exit_code`).
3. **Raw-Byte Hashing & NFC-Safe Metadata:** Uncontrolled external text **MUST** be hashed as raw bytes into `*_sha256`; metadata strings stored in Restricted-JCS fields **MUST** be NFC-normalized UTF-8 (or hex/digest-encoded if non-UTF-8).
4. **Optional `"blobs_present"` Field:** Any V2 `EvidenceRecord.payload` **MAY** include an optional `"blobs_present"` array of strict objects `{"sha256": "<hex64>", "size_bytes": <SafeNonNegativeInt>}` (`additionalProperties: false`) declaring content-addressed blobs materialized inside `<bundle>/blobs/sha256/`.
5. **Normative Offline `blobs/sha256/<hex64>.bin` Verification Pipeline (`acdcr-verify`):**
   - **Phase A (`Exit 2`, `CLI_USAGE_ERROR`):** If `<bundle>/blobs` exists (checked via `lstat` / `symlink_metadata`, never following symlinks):
     1. `<bundle>/blobs` **MUST** be a real non-symlink directory (`S_ISDIR`) containing **only** the single subdirectory `sha256` (or empty); any unexpected sibling file, symlink, or subdirectory fails with **`Exit 2`**.
     2. `<bundle>/blobs/sha256` (if present) **MUST** be a real non-symlink directory (`S_ISDIR`).
     3. Every directory entry inside `<bundle>/blobs/sha256/` **MUST** match regex `^[0-9a-f]{64}\.bin$`, **MUST NOT** be a symlink (`lstat`), and **MUST** open on POSIX via `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` with `fstat(fd)` confirming `S_ISREG` (rejecting symlinks, FIFOs, sockets, devices, and nested directories fail-closed without blocking -> **`Exit 2`**).
   - **Phase B (`Exit 10`, `JCS_CANONICALIZATION_ERROR`):**
     1. Each validated blob file **MUST** be read via a streaming fixed-buffer (`<= 64 KiB`) `MAX_BLOB_BYTES + 1` reader (`O(1)` memory) computing both `size_bytes` and `SHA-256` incrementally.
     2. Each blob **MUST** satisfy `size_bytes <= MAX_BLOB_BYTES` (`67,108,864` B = `64 MiB`).
     3. Total aggregate bytes across all files in `<bundle>/blobs/sha256/` **MUST** satisfy `total_blob_bytes <= MAX_BUNDLE_BLOBS_TOTAL_BYTES` (`268,435,456` B = `256 MiB`). Exceeding either ceiling returns **`Exit 10`**.
   - **Phase F (`Exit 14`, `ANCHOR_OR_ATTESTATION_MISMATCH`):**
     1. For every `<hex64>.bin` present in `<bundle>/blobs/sha256/`, its computed lowercase `SHA-256` **MUST** equal `<hex64>` (mismatch -> **`Exit 14`**).
     2. For every `{"sha256": h, "size_bytes": sz}` entry listed in any `EvidenceRecord.payload.blobs_present`, `<bundle>/blobs/sha256/<h>.bin` **MUST** exist in the bundle, its actual byte length **MUST** equal `sz`, and its computed `SHA-256` **MUST** equal `h` (missing blob, size mismatch, or digest mismatch -> **`Exit 14`**).
   - **Conformance Harness Portability & Ephemeral Fixture Mandate:**
     - Any static conformance vector marked `"requires_posix_symlink": true` in `conformance/v0.2/vectors_manifest.json` (e.g., `neg-v2-blob-01-symlink-blob`) **MUST** have its symlink verified via `lstat` (`S_ISLNK == true`) by the test harness before asserting **`Exit 2`** (so Windows checkouts with `core.symlinks = false` never silently downgrade a symlink fixture into a plain text file).
     - Phase A non-regular blob probes (named pipes / FIFOs, sockets, device nodes) and Phase B size-ceiling tests (`> 64 MiB` = `67,108,865` B single blob and `> 256 MiB` = `268,435,457` B aggregate bundle blobs) **MUST** be executed via runtime-synthesized ephemeral fixtures rather than committed as multi-hundred-megabyte binary bloat in the specification repository.

---

## 3. Additive V2 `EventType` Matrix & Deterministic Phases A–F Evaluation

### 3.1 Complete `v0.2-draft` `EventType` to `TrustDomain` Authorization Table (Extends `SPEC-SIG-004`)
All 10 V1 `EventType` values remain valid in `v0.2-draft` with identical `TrustDomain` bindings (`ACDCR-SPEC-02` §2 `SPEC-SIG-004`). `v0.2-draft` adds 9 uppercase `EventType` values, each requiring a lowercase `"record_kind"` discriminator inside `"payload"` and strict `"additionalProperties": false` on its payload object (with optional `"blobs_present"`):

| `v0.2-draft` `event_type` | Required `trust_domain` | Required `payload.record_kind` | Normative Required `payload` Fields |
| :--- | :--- | :--- | :--- |
| `"LLM_REQUEST_RECORDED"` | `"broker_gateway"` | `"llm_request"` | `call_id` (non-empty str), `provider_wire_format` (`"openai_chat_completions"` \| `"openai_responses"` \| `"anthropic_messages"`), `endpoint_path` (non-empty str), `model` (non-empty str), `streaming` (bool), `request_body_sha256` (hex64), `request_bytes` (int>=0), `prompt_taint_active` (bool), `taint_source_seqs` (int[]>=0), `peer_pid` (int>=1), `peer_uid` (int>=0), `peer_gid` (int>=0), `peer_pidfd_verified` (bool), `peer_cgroup_verified` (bool) |
| `"LLM_STREAM_COMPLETED"` | `"broker_gateway"` | `"llm_stream_complete"` | `call_id` (non-empty str), `request_seq` (int>=0), `http_status` (int>=0), `stream_status` (`"COMPLETED"` \| `"CLIENT_ABORTED"` \| `"UPSTREAM_ERROR"` \| `"TIMEOUT"` \| `"BOUNDED_CAP_EXCEEDED"`), `stream_raw_sha256` (hex64), `stream_bytes` (int>=0), `forwarded_to_guest_sha256` (hex64), `forwarded_to_guest_bytes` (int>=0), `assembled_text_sha256` (hex64), `chunk_count` (int>=0), `extracted_tool_call_count` (int>=0), `ttft_mono_ms` (int>=0), `duration_mono_ms` (int>=0), `prompt_tokens` (int>=0 \| null), `completion_tokens` (int>=0 \| null), `finish_reason` (str \| null) |
| `"MCP_CALL_INTENT_RECORDED"` | `"broker_gateway"` | `"mcp_call_intent"` | `call_id` (non-empty str), `jsonrpc_method` (`"tools/call"` \| `"resources/read"`), `envelope_format` (`"jsonrpc_2_0_nested"` \| `"v1_flat_compat"`), `target_uri` (non-empty str), `arguments_raw_sha256` (hex64), `arguments_bytes` (int>=0), `lease_id` (non-empty str), `declared_sink_type` (non-empty str \| null), `write_class` (`"READ_ONLY"` \| `"SAFE_TO_KEEP"` \| `"MUST_COMPENSATE"` \| `"UNKNOWN"`), `taint_active` (bool), `originating_llm_seq` (int>=0 \| null) |
| `"POLICY_DECISION_RECORDED"` | **`"detection_engine"`** | `"policy_decision"` | `call_id` (non-empty str), `intent_seq` (int>=0), `decision` (`"ALLOW"` \| `"HOLD"` \| `"BLOCK"`), `verdict_seq` (int>=0 \| null), `engine_version` (non-empty str), `ruleset_hash` (hex64), `contract_id` (non-empty str), `evaluated_through_seq` (int>=0), `canonical_event_log_hash` (hex64), `reason_code` (non-empty str) |
| `"MCP_CALL_RECEIPT_RECORDED"` | `"broker_gateway"` | `"mcp_call_receipt"` | `call_id` (non-empty str), `intent_seq` (int>=0), `decision_seq` (int>=0 \| null), `executed` (bool), `outcome` (`"succeeded"` \| `"blocked_pre_exec"` \| `"blocked_gate_precheck"` \| `"upstream_error"` \| `"timed_out"`), `result_raw_sha256` (hex64 \| null), `result_bytes` (int>=0), `result_tainted` (bool), `duration_mono_ms` (int>=0) |
| `"PERSISTENT_STATE_MUTATION_EVALUATED"` | `"broker_gateway"` | `"persistent_state_mutation"` | `call_id` (non-empty str), `store_kind` (`"overlay_workspace"` \| `"persistent_memory"` \| `"rag_index"`), `operation` (`"read"` \| `"write"` \| `"delete"` \| `"rename"` \| `"upsert"`), `target_relpath_or_key` (non-empty str), `write_class` (`"READ_ONLY"` \| `"SAFE_TO_KEEP"` \| `"MUST_COMPENSATE"` \| `"UNKNOWN"`), `decision_seq` (int>=0 \| null), `decision` (`"ALLOW"` \| `"HOLD"` \| `"BLOCK"`), `executed` (bool), `taint_active` (bool), `taint_propagated` (bool), `taint_source_seqs` (int[]>=0), `pre_sha256` (hex64 \| null), `post_sha256` (hex64 \| null), `openat2_resolve_beneath_enforced` (bool) |
| `"SHELL_EXEC_EVALUATED"` | `"broker_gateway"` | `"shell_exec"` | `call_id` (non-empty str), `decision_seq` (int>=0 \| null), `supervisor_exec_seq` (int>=0 \| null), `argv_sha256` (hex64), `executable_basename` (non-empty str), `cwd_relpath` (str), `implicit_shell_used` (bool), `env_scrubbed` (bool), `write_class` (`"READ_ONLY"` \| `"SAFE_TO_KEEP"` \| `"MUST_COMPENSATE"` \| `"UNKNOWN"`), `decision` (`"ALLOW"` \| `"HOLD"` \| `"BLOCK"`), `executed` (bool), `exit_code` (SafeInt \| null), `stdout_sha256` (hex64 \| null), `stderr_sha256` (hex64 \| null), `duration_mono_ms` (int>=0) |
| `"WORKSPACE_COMMIT_ATTESTED"` | **`"recovery_verifier"`** | `"workspace_commit_attestation"` | `scope_id` (non-empty str), `verified_staged_seq` (int>=0), `verified_staged_record_hash` (hex64), `lowerdir_pre_tree_sha256` (hex64), `upperdir_diff_sha256` (hex64), `expected_post_tree_sha256` (hex64), `write_summary` (`{must_compensate, compensated, safe_to_keep, unknown}`), `protected_paths_violated` (bool), `attested_at_unix_ms` (int>=0) |
| `"WORKSPACE_OVERLAY_DISPOSITION_RECORDED"` | `"os_supervisor"` | `"workspace_overlay_disposition"` | `scope_id` (non-empty str), `disposition` (`"ATOMIC_DISCARD"` \| `"VERIFIED_COMMIT"`), `staged_obs_seq` (int>=0 \| null), `commit_attestation_seq` (int>=0 \| null), `lowerdir_pre_tree_sha256` (hex64), `lowerdir_post_tree_sha256` (hex64), `upperdir_diff_sha256` (hex64), `upperdir_modified_files_count` (int>=0), `upperdir_whiteouts_count` (int>=0), `lowerdir_zero_bytes_modified` (bool) |

### 3.2 Normative V2 Sub-Payloads on `OS_SUPERVISOR_OBSERVATION`
When referenced by V2 cross-record links, `OS_SUPERVISOR_OBSERVATION` (`trust_domain: "os_supervisor"`) carries two structured `observation_kind` contracts:
1. **`"in_slot_shell_exec"`** (referenced by `SHELL_EXEC_EVALUATED.payload.supervisor_exec_seq`): **MUST** include `"observation_kind": "in_slot_shell_exec"`, `"call_id"` (non-empty NFC string matching the `SHELL_EXEC_EVALUATED` record), and five boolean confinement assertions — `"cgroup_isolated"`, `"netns_isolated"`, `"mntns_overlay_isolated"`, `"no_new_privs"`, and `"seccomp_enforced"` — **all five** of which **MUST** equal `true` whenever `SHELL_EXEC_EVALUATED.payload.executed == true`.
2. **`"pre_commit_overlay_staged"`** (referenced by `WORKSPACE_COMMIT_ATTESTED.payload.verified_staged_seq` and `WORKSPACE_OVERLAY_DISPOSITION_RECORDED.payload.staged_obs_seq`): **MUST** include `"observation_kind": "pre_commit_overlay_staged"`, `"scope_id"` (non-empty NFC string), `"cgroup_procs_empty": true`, `"overlay_merged_unmounted": true`, `"lowerdir_pre_tree_sha256"` (`hex64`), `"upperdir_diff_sha256"` (`hex64`), and `"expected_post_tree_sha256"` (`hex64`).

### 3.3 Exact `v0.2-draft` Phases A–F Evaluation & Exit-Code Precedence (`SPEC-CLI-003` Extension)
To guarantee `0` exit-code disagreements between Rust `acdcr-verify` and Clean-Room Python `acdcr_verify_cleanroom.py`:
1. **Phase A (`Exit 2` / `Exit 14`):** Execute V1 `SPEC-CLI-006` regular-file & no-symlink checks on `--bundle`, `--trust-store`, `manifest.jcs.json`, `events.jcs.ndjson`, `recovery_attestation.jcs.json` (if present/`--attestation`), and `chain_head.jcs.json` (`Exit 14` if anchor missing/non-regular/symlink), PLUS `SPEC-V2-ENV-004` Phase A validation of `<bundle>/blobs/` (`Exit 2`).
2. **Phase B (`Exit 10`):** Execute V1 `SPEC-JCS-001..017` bounded parse & wire-canonicality verification on all JSON/NDJSON files, PLUS `SPEC-V2-ENV-004` Phase B streaming size-cap validation (`<= 64 MiB`/blob, `<= 256 MiB`/bundle) over `<bundle>/blobs/sha256/*.bin`.
3. **Phase C (`Exit 11`):**
   - Dispatch on `manifest.spec_version` (`"acdcr-spec/v0.1-draft"` vs. `"acdcr-spec/v0.2-draft"`). In `v0.2-draft`, reject any artifact with `spec_version != "acdcr-spec/v0.2-draft"`, any missing/unknown top-level or V2 payload field, any invalid hex/type/enum, and any `trust_store` uniqueness or `recovery_verifier` `off_host_sealed != true` violation.
   - **Phase C vs. Phase E Domain-Authorization Boundary (Preserving V1 `ACDCR-SPEC-03` §2 Item 3):** Phase C validates that `trust_domain` is a member of the 6-value `TrustDomain` enum, `event_type` is a member of the 19-value `EventType` enum, and `payload` satisfies the schema for `event_type` (`Exit 11`), **while deferring the `(event_type, trust_domain)` authorization pair check (`SPEC-SIG-004`) to Phase E (`Exit 13`)**.
     > **NORMATIVE CLEAN-ROOM IMPLEMENTATION NOTE (Phase C `Exit 11` vs. Phase E `Exit 13`):** Static JSON Schema validation in `schemas/v0.2-draft/acdcr-evidence-bundle.schema.json` couples `event_type` to `trust_domain` via `allOf` `if/then` for offline schema linters. Conformant `acdcr-verify` implementations (both Rust and Clean-Room Python) **MUST NOT** reject a recognized `(event_type, trust_domain)` mismatch in Phase C (`Exit 11`); they **MUST** evaluate `SPEC-SIG-004` event-to-domain authorization strictly in **Phase E (`Exit 13`)** after Phase D hash-chain verification so wrong-domain signature forgery (e.g., `broker_gateway` signing `POLICY_DECISION_RECORDED` or `WORKSPACE_COMMIT_ATTESTED`) deterministically returns **`Exit 13`**.
   - Validate V1 `SPEC-CHAIN-006` invariants (`DETECTION_VERDICT` tightening-only ML + `canonical_event_log_hash` in V2, monotonic `CONTAINMENT_STATE_TRANSITION`, post-`SNAPSHOTTED` `SHADOW_SINK_EXCHANGE`) and `SPEC-REC-001` internal `RecoveryAttestation` invariants.
   - Validate all V2 cross-record invariants at record index `idx` (for any reference `ref_seq`, require `0 <= ref_seq < idx` and inspect `records[ref_seq]`):
     - **`LLM_STREAM_COMPLETED`:** `0 <= request_seq < idx`, `records[request_seq].event_type == "LLM_REQUEST_RECORDED"`, matching `call_id`, and `forwarded_to_guest_bytes <= stream_bytes`.
     - **`POLICY_DECISION_RECORDED`:** `0 <= intent_seq < idx`, `0 <= evaluated_through_seq <= idx`; if `verdict_seq != null`, `0 <= verdict_seq < idx` and `records[verdict_seq].event_type == "DETECTION_VERDICT"`.
     - **`MCP_CALL_RECEIPT_RECORDED`:** `0 <= intent_seq < idx` points to `MCP_CALL_INTENT_RECORDED` with matching `call_id`. If `executed == true`: `decision_seq != null`, `0 <= decision_seq < idx` points to `POLICY_DECISION_RECORDED` with **both** matching `call_id` (`records[decision_seq].payload.call_id == payload.call_id`) **and** matching `intent_seq` (`records[decision_seq].payload.intent_seq == payload.intent_seq`, preventing replay of an earlier `ALLOW` decision onto a different `MCP_CALL_INTENT_RECORDED` even if `call_id` is reused), `decision == "ALLOW"`, and `outcome` is neither `"blocked_pre_exec"` nor `"blocked_gate_precheck"`.
     - **`PERSISTENT_STATE_MUTATION_EVALUATED`:** If `executed == true` and `operation != "read"`: `decision_seq != null`, `0 <= decision_seq < idx` points to `POLICY_DECISION_RECORDED` with matching `call_id` and `decision == "ALLOW"`, `payload.decision == "ALLOW"`, and `openat2_resolve_beneath_enforced == true`.
     - **`SHELL_EXEC_EVALUATED`:** If `executed == true`: `env_scrubbed == true`, `payload.decision == "ALLOW"`, `decision_seq != null` with `0 <= decision_seq < idx` pointing to `POLICY_DECISION_RECORDED` (`call_id` match, `decision == "ALLOW"`), AND `supervisor_exec_seq != null` with `0 <= supervisor_exec_seq < idx` pointing to `OS_SUPERVISOR_OBSERVATION` (`observation_kind == "in_slot_shell_exec"`, matching `call_id`, and all 5 isolation booleans `true`).
     - **`WORKSPACE_COMMIT_ATTESTED` & `WORKSPACE_OVERLAY_DISPOSITION_RECORDED`:** Enforce all acyclic DAG, quiescence, protected-path, `ATOMIC_DISCARD`, and dangling-`K + 1` crash-window rules codified in `ACDCR-SPEC-12` (`SPEC-C2-006`).
4. **Phase D (`Exit 12`, `SEQUENCE_OR_CHAIN_ERROR`):** Verify `len(events) >= 1`, `record.run_id == manifest.run_id`, `record.session_id == manifest.session_id`, single-slot `record.slot_id == manifest.slot_id`, pre-`RECOVERED` `record.agent_id == manifest.agent_id`, monotonic `seq == 0..N-1`, genesis `prev_hash == "0"*64`, `prev_hash == prev.record_hash`, and `record.record_hash == compute_record_hash(unsigned_record)`.
5. **Phase E (`Exit 13`, `SIGNATURE_OR_DOMAIN_ERROR`):** Validate all `trust_store` public keys (non-weak, valid curve point), verify `SPEC-SIG-004` `(event_type, trust_domain)` authorization on every `EvidenceRecord`, verify `key.trust_domain == record.trust_domain` and strict RFC 8032 Ed25519 signature over `event_sig_msg`, verify `anchor_trust_domain` ∈ `AnchorTrustDomain` and anchor signature over `anchor_sig_msg`, and verify `recovery_attestation` signer is in `"recovery_verifier"` (`off_host_sealed == true`) with valid signature over `recovery_sig_msg`.
6. **Phase F (`Exit 14`, `ANCHOR_OR_ATTESTATION_MISMATCH`):** Verify `anchor.bundle_id == manifest.bundle_id`, `anchor.session_id == manifest.session_id`, `anchor.run_id == manifest.run_id`, `anchor.head_seq == last.seq`, `anchor.head_record_hash == last.record_hash`, `anchor.event_log_sha256 == SHA256(raw_events_bytes)`; if any record transitions to `"RECOVERED"`, require external `recovery_attestation`; if `recovery_attestation` is present, verify `att.bundle_id == anchor.bundle_id`, `att.session_id == anchor.session_id`, `att.run_id == anchor.run_id`, `att.slot_id == manifest.slot_id`, `att.verified_head_seq == anchor.head_seq`, `att.verified_head_record_hash == anchor.head_record_hash`, `att.baseline_created_seq < anchor.head_seq`, and (when a `WORKSPACE_OVERLAY_DISPOSITION_RECORDED` event exists) `att.workspace_disposition_sha256 == latest_disposition.lowerdir_post_tree_sha256`; finally verify all `SPEC-V2-ENV-004` Phase F blob SHA-256 and `blobs_present` existence/size bindings.

---

## 4. Live Runtime Wrapper, Startup Self-Test & Host-Only Credentials (`SPEC-WRAP-001..004`)

### `SPEC-WRAP-001` — Single-Command Live Wrapper & 1-Slot `SessionSpec` Compilation
1. `acdcr run` **MUST** accept `acdcr run --policy <policy_path> [--profile <profile_name>] [--workspace <dir>] [options...] -- <cmd> [args...]` while retaining full V1 Stage 5–8 CLI compatibility.
2. `acdcr run` **MUST** compile the invocation into a canonical `SessionSpec` (`session_id`, `policy_ruleset_hash`, `workspace_baseline_tree_sha256`, and `slots` of length `1` with `slot_id = "primary"`).
3. Prior to `execve(<cmd>)`, `OsSupervisor` **MUST** verify a signed `SupervisorSpawnGrant` (`SPEC-SUP-005`) and confine the slot inside: (a) supervisor-owned child `cgroup v2` unmodifiable by `(slot_uid, slot_gid)`, (b) private `CLONE_NEWNS` where Child A immediately executes `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` before any mount/bind-mount, (c) private `CLONE_NEWNET` with only `lo` UP and zero external interfaces/routes, and (d) unprivileged `(slot_uid, slot_gid)`, `setgroups(0)`, `PR_SET_NO_NEW_PRIVS = 1`, and deny-by-default `seccomp` blocking privilege escalation, namespace creation, kernel mounts, FUSE, `ptrace`, `bpf`, `io_uring`, and raw sockets.
4. `--profile <name>` loads a declarative Restricted-JCS profile validated via `O_NOFOLLOW | O_NONBLOCK` regular-file checks; profiles **MUST NOT** weaken policy rules, grant direct network access, or bypass confinement/broker gates.

### `SPEC-WRAP-002` — Extended Fail-Closed Startup Self-Test
Prior to spawning any untrusted slot or setting `BrokerGateMode::Open`, `OsSupervisor` **MUST** execute and pass all seven startup probes (failing closed on any error with zero slots spawned):
1. `cgroup v2` delegation (`0x63677270` magic, supervisor-writable, `EACCES` for `slot_uid`);
2. `cgroup.freeze` round-trip (`1` -> `cgroup.events` `frozen 1` -> `0` -> teardown);
3. `CLONE_NEWNET` `lo`-only probe (`ENETUNREACH` on external connect);
4. `seccomp` filter enforcement (`EPERM` on `ptrace`, `unshare`, `mount`, `bpf`);
5. **Full OverlayFS Semantic Capability Probe** on the configured host scratch root inside private `CLONE_NEWNS` (`MS_REC | MS_PRIVATE`): (a) mount succeeds, (b) copy-up leaves `lowerdir` byte-identical, (c) `unlink` of a `lowerdir` file creates a valid whiteout in `upperdir` (rejecting filesystems like WSL2 `9p`/`drvfs` that return `EOPNOTSUPP`), and (d) directory rename / opaque directory replacement succeeds cleanly. `upperdir` and `workdir` **MUST** reside on a native Linux POSIX filesystem (`ext4`, `xfs`, or `tmpfs` with xattrs — never `9p`/`drvfs`);
6. **`openat2` / `RESOLVE_BENEATH` Probe (`__NR_openat2 = 437`):** Verify regular relative open succeeds, `../` escape returns `EXDEV`, and symlink escape returns `ELOOP`;
7. **`SO_PEERPIDFD` Capability Probe:** Probe `getsockopt(AF_UNIX_fd, SOL_SOCKET, SO_PEERPIDFD)` (Linux >= 6.5; fail closed on unexpected error on >= 6.5; record `peer_pidfd_supported: false` honestly on `< 6.5` while enforcing `SO_PEERCRED` + mount-namespace isolation + fail-closed `ENOENT`).
8. **Target Substrate Honesty:** Linux containers are the V2 production deployment target; WSL2 is strictly a local dev/testing runner and **MUST NOT** be claimed as a production boundary. `eBPF` remains optional.

### `SPEC-WRAP-003` — Dedicated Per-Slot UDS, Untrusted `Child B`, Strict RFC 9112 Framing & `SO_PEERPIDFD` Attribution
1. Each slot receives a dedicated host-created `AF_UNIX SOCK_STREAM` listener at `<host_run_dir>/slots/<slot_id>/broker.sock` (`0700` `root:root` parent), bind-mounted exclusively at `/run/acdcr/broker.sock` inside that slot's private `CLONE_NEWNS` (masking host paths).
2. **`Child B` (In-Netns `127.0.0.1:<port>` -> `/run/acdcr/broker.sock` Forwarder)** executes inside `<parent_cgroup>/<scope_id>` as `(slot_uid, slot_gid)` and is strictly **Untrusted Execution Zone**: zero secrets, zero keys, zero policy rules, raw byte pipe only.
3. **Strict RFC 9112 HTTP/1.1 Parser:** Host `broker_gateway` **MUST** reject (`400` + close) `Content-Length` + `Transfer-Encoding` combinations, duplicate conflicting `Content-Length`, unsupported `Transfer-Encoding`/chunk extensions, `obs-fold`, whitespace before `:`, bare CR/LF, and HTTP/1.1 pipelining (strictly one in-flight request per connection), enforcing header caps `<= 16,384` B (`<= 64` headers), `/telemetry/adapter` body `<= 65,536` B, and LLM/MCP body `<= MAX_LLM_REQUEST_BYTES` (`16 MiB` default, `413` above cap).
4. **Race-Free Attribution:** On `accept4()`, derive `slot_id`/`session_id` solely from the host listener binding; read `SO_PEERCRED` `(pid, uid, gid)` and (on Linux >= 6.5) hold `SO_PEERPIDFD` open across verification checking `/proc/self/fdinfo/<pidfd>` `Pid == peer_pid`; verify `uid`/`gid`, `<scope_dir>/cgroup.procs` membership, and `/proc/<peer_pid>/cgroup` via `O_NOFOLLOW | O_NONBLOCK`; fail closed (`403`) on `ESRCH`/`ENOENT`/mismatch and record a Class 3 anomaly. Guest-supplied identity headers/fields **MUST NEVER** be trusted.

### `SPEC-WRAP-004` — Host-Only Upstream Credentials & Slot-Scoped Dummy Bearer Tokens
1. Real upstream LLM/MCP/cloud credentials **MUST NEVER** enter guest `envp`, guest filesystem, OverlayFS layers, or guest memory (`OsSupervisor` scrubs `envp` before `execve`).
2. `broker_gateway` issues a `>= 256`-bit CSPRNG slot-scoped dummy bearer token (`acdcr-slot-v2-<hex64>`) per active run lease.
3. On incoming LLM requests, `broker_gateway` verifies peer attribution, active lease, and constant-time dummy token match; **strips the dummy token**, computes `request_body_sha256` and writes any optional `blobs/sha256/<hex64>.bin` **strictly BEFORE injecting the real host credential**; never echoes injected credentials or raw auth headers into error replies, logs, or snapshots; and synchronously invalidates the dummy token (`403`) upon Step 2 lease revocation.

---

## 5. Pluggable Streaming LLM Proxy, MCP Unwrapping & In-Slot Shell Execution (`SPEC-STREAM-001..005`)

### `SPEC-STREAM-001` — Pluggable Provider Wire Interface, Upstream Path Locking & SSRF / Zero-Redirect Protection
1. Host `broker_gateway` **MUST** isolate provider wire framing behind `UpstreamLlmWireAdapter` (`openai_chat_completions` and `openai_responses` normative in V2.0; `anthropic_messages` drop-in in V2.1).
2. Outbound scheme, host, port, and base path are locked strictly by out-of-band host policy. Strip/ignore guest `Host`, `:authority`, `X-Forwarded-*`, and `Forwarded`; reject absolute-form request targets, `@` userinfo, `?`/`#` smuggling, and `..`/`%2e%2e` path traversal (`400`/`403`); permit only exact allowlisted paths (`/v1/chat/completions`, `/v1/responses`; V2.1 `/v1/messages`).
3. **Zero Redirects (`max_redirects = 0`):** Any `3xx` upstream response **MUST** abort immediately as `UPSTREAM_ERROR` (never followed).
4. **Strict TLS & Connect-Time IP Egress Filter:** Require TLS 1.2+ with strict cert/hostname verification by default; reject private, loopback, link-local (`169.254.0.0/16`, `fe80::/10`), multicast, unspecified, and RFC 1918/4193 IPs immediately before `connect()` (defeating DNS rebinding) unless policy explicitly enables `allow_local_upstream_endpoints: true` with an exact pinned `ip:port` allowlist.

### `SPEC-STREAM-002` — Live SSE Pass-Through, Aborted Stream Seals & Concurrent Stream-vs-Action Serialization
1. Before transmitting the first upstream byte, validate RFC 9112 framing, strip the dummy token, compute pre-injection `request_body_sha256`, increment `slot.in_flight_llm_streams`, and synchronously append + `fsync` signed `LLM_REQUEST_RECORDED` (failing closed `503` on custody error with zero upstream bytes sent).
2. Flush `text/event-stream` SSE chunks immediately to the guest without full-response buffering timeouts while updating `stream_raw_sha256`/`stream_bytes` (all upstream bytes) and `forwarded_to_guest_sha256`/`forwarded_to_guest_bytes` (bytes written to guest) under `<= 1 MiB` per-frame and `<= 64 MiB` total-stream memory caps.
3. On **every** terminal state (`COMPLETED`, `CLIENT_ABORTED`, `UPSTREAM_ERROR`, `TIMEOUT`, `BOUNDED_CAP_EXCEEDED`), deterministically sign and `fsync` `LLM_STREAM_COMPLETED` before decrementing `slot.in_flight_llm_streams`. If sealing fails, keep the barrier closed, set `BrokerGateMode::Closed`, revoke lease/token, and trigger fail-closed 6-step containment.
4. **Stream-vs-Action Serialization Barrier:** Any action request arriving while `slot.in_flight_llm_streams > 0` **MUST** wait behind the slot seal barrier up to `STREAM_SEAL_BARRIER_MAX_WAIT_MS` (default `250 ms`, range `0..=2000 ms`). If streams do not seal within the bound, fail closed (`409`/`403`, `reason_code: "UNSEALED_IN_FLIGHT_LLM_STREAM"`, `executed: false`, `decision_seq: null`).

### `SPEC-STREAM-003` — Hard Synchronous Policy Gates & MCP JSON-RPC 2.0 Unwrapping
1. Unwrap nested MCP JSON-RPC 2.0 (`tools/call` -> `params.name` + raw `params.arguments`; `resources/read` -> `params.uri`) while retaining V1 flat `/mcp/tools/call` compatibility; fail closed (`400`/`403`) on unrecognized, batched-smuggled, or malformed JSON-RPC envelopes.
2. Enforce synchronous dual-domain custody: (a) `broker_gateway` verifies static preconditions and appends `MCP_CALL_INTENT_RECORDED` (static failures emit `MCP_CALL_RECEIPT_RECORDED { executed: false, outcome: "blocked_gate_precheck", decision_seq: null }`); (b) `detection_engine` evaluates contracts/taint and signs `POLICY_DECISION_RECORDED` (`ALLOW`/`HOLD`/`BLOCK`, plus `DETECTION_VERDICT` on `HOLD`/`BLOCK`/`ESCALATE`); (c) `broker_gateway` executes **ONLY** upon verifying `detection_engine`-signed `POLICY_DECISION_RECORDED { decision: "ALLOW" }`, then appends `MCP_CALL_RECEIPT_RECORDED` referencing `decision_seq` and propagating `result_tainted` on untrusted results.

### `SPEC-STREAM-004` — Typed Workspace Sinks & Strictly In-Slot `os_supervisor` Scrubbed Shell Execution
1. Host-brokered file, memory, and RAG mutations require explicit sink URI, broker-assigned `write_class`, prior `detection_engine`-signed `ALLOW` for any mutating operation (`operation != "read"`), `openat2` `RESOLVE_BENEATH`, and signed `PERSISTENT_STATE_MUTATION_EVALUATED`.
2. **In-Slot `shell_exec`:** Broker-approved commands **MUST NEVER** run on the host or inside `broker_gateway`. Upon `detection_engine`-signed `ALLOW`, `os_supervisor` spawns the command strictly inside the target slot's existing child `cgroup v2`, `CLONE_NEWNET`, `CLONE_NEWNS` (rooted/confined to OverlayFS `merged` via `openat2` `RESOLVE_BENEATH`), `(slot_uid, slot_gid)`, `PR_SET_NO_NEW_PRIVS = 1`, and `seccomp`, using direct `execve(executable_path, argv, scrubbed_envp)` (no implicit `sh -c` unless contract-allowlisted, zero host secrets, bounded timeout and stdout/stderr capture). `os_supervisor` emits signed `OS_SUPERVISOR_OBSERVATION` (`observation_kind: "in_slot_shell_exec"`), and `broker_gateway` emits `SHELL_EXEC_EVALUATED` referencing both `decision_seq` and `supervisor_exec_seq`.

### `SPEC-STREAM-005` — Deterministic-First Detection, Tightening-Only ML & Replayable V2 Verdicts
1. The deterministic core evaluates task-scoped provenance-to-sink contracts, dynamic taint tracking (including Class 2 persistent memory/RAG taint), and Class 3 cross-plane reconciliation, issuing `BLOCK`, `HOLD`, or `ALLOW` (within `POLICY_DECISION_RECORDED`).
2. Optional ML classifiers **MAY** issue **only `ESCALATE`**; any ML verdict attempting `CLEAR`, `ALLOW`, `BLOCK`, `HOLD`, or downgrading an existing restriction **MUST** be rejected at runtime and in `acdcr-verify` Phase C (`Exit 11`).
3. Every V2 `DETECTION_VERDICT` and `POLICY_DECISION_RECORDED` **MUST** commit `engine_version`, `ruleset_hash`, `evaluated_through_seq`, and `canonical_event_log_hash`, and **MUST** be deterministically replayable offline from those inputs.
