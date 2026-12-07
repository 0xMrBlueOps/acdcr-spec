# RFC-0002: Regular-File & Symlink Policy, NDJSON Record Termination, and V1 64 MiB Buffering Ceiling

- **RFC ID:** `RFC-0002`
- **Amends:** `ACDCR-SPEC-01` (`v0.1-draft+a1` -> `v0.1-draft+a2`) and `ACDCR-SPEC-03` (`v0.1-draft+a1` -> `v0.1-draft+a2`)
- **Wire `spec_version` Compatibility:** Preserves `"acdcr-spec/v0.1-draft"` (all 69 compliant vectors and historical bundles remain unchanged).
- **Status:** `ACCEPTED`

---

## 1. Regular-File Validation & Explicit No-Symlink Policy (`SPEC-CLI-006`)

### Problem
Without file-type and symlink checks prior to reading, passing a named pipe (`mkfifo`) with no writer blocks `open()` indefinitely in the kernel, passing a character device (`/dev/zero`) streams synthetic bytes, passing a directory triggers platform-dependent read errors, and placing a symlink inside an untrusted bundle directory enables path-escape reads or TOCTOU swaps between `stat` and `open`, while a broken symlink at `<bundle>/recovery_attestation.jcs.json` was ignored by `Path::exists()` / `os.path.exists()`.

### Normative Resolution (`SPEC-CLI-006`)
1. **Terminal No-Symlink Policy:** The `--bundle <DIR>` path, explicit CLI file paths (`--trust-store`, `--anchor`, `--attestation`), and all bundle-internal artifact paths (`manifest.jcs.json`, `events.jcs.ndjson`, `chain_head.jcs.json`, `recovery_attestation.jcs.json`) **MUST NOT** be symbolic links (`lstat` / `symlink_metadata` check; broken symlinks at `<bundle>/recovery_attestation.jcs.json` **MUST** also be detected via `lstat` and rejected rather than treated as absent).
2. **Strict Regular-File Requirement:** `--bundle <DIR>` **MUST** be a real directory (`S_ISDIR` and not `S_IFLNK`). Every ingested artifact file **MUST** be a regular file (`S_ISREG`), rejecting directories, FIFOs/named pipes (`S_ISFIFO`), sockets (`S_ISSOCK`), character devices (`S_ISCHR`), and block devices (`S_ISBLK`).
3. **Non-Blocking TOCTOU-Safe Descriptor Open:** On POSIX systems, verifiers **MUST** open artifact files with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` and verify `fstat(fd)` `S_ISREG` on the opened file descriptor before reading `LIMIT + 1` bytes, guaranteeing fail-closed termination without hanging even if a path is a writerless FIFO or swapped concurrently.
4. **Deterministic Exit Mapping:** Violations on `--bundle`, `--trust-store`, `manifest.jcs.json`, `events.jcs.ndjson`, explicit `--attestation`, or `<bundle>/recovery_attestation.jcs.json` return **`Exit 2` (`CLI_USAGE_ERROR`)**; violations on `--anchor` or `<bundle>/chain_head.jcs.json` return **`Exit 14` (`ANCHOR_OR_ATTESTATION_MISMATCH`)**.

---

## 2. Explicit NDJSON Record LF Termination (`SPEC-JCS-010(2)` Clarification)

In an append-only NDJSON event log (`events.jcs.ndjson`), `0x0A` (`\n`) marks atomic record completion. `SPEC-JCS-010(2)` is tightened so that **every** record in a non-empty `.ndjson` stream—including the final record—**MUST** terminate with a single `0x0A` (`\n`) byte. Both a final record truncated mid-JSON and a syntactically complete final JSON record missing its trailing `0x0A` are rejected in Phase B with **`Exit 10` (`JCS_CANONICALIZATION_ERROR`)**. (A `0`-byte `events.jcs.ndjson` continues to yield `0` records in Phase B and fail in Phase D with `Exit 12`.)

---

## 3. Architectural Decision: V1 `64 MiB` NDJSON Buffering Ceiling vs. V2 Streaming

### Decision
Single-pass `O(1 MiB)` incremental NDJSON verification **does not belong in V1** and is explicitly deferred to V2. V1 retains bounded whole-stream ingestion up to **`67,108,864` bytes (`64 MiB`)** (`SPEC-JCS-012`), documented as an explicit architectural memory ceiling.

### Rationale (Preserving Normative `SPEC-CLI-003` Precedence & TOCTOU Immunity)
1. **Phase Precedence Conflict:** `SPEC-CLI-003` mandates that Phase B (`Exit 10`) complete across all records of `events.jcs.ndjson`, `chain_head.jcs.json`, and `recovery_attestation.jcs.json` *before* Phase C (`11`), Phase D (`12`), or Phase E (`13`) verdicts are evaluated. Single-pass streaming that evaluates schema, sequence, or signature rules on record `0` before scanning record `N` for Phase B JCS faults would alter normative exit codes on multi-fault bundles.
2. **Multi-Pass TOCTOU Avoidance:** Two-pass disk streaming (Pass 1 for Phase B + SHA-256, Pass 2 for Phases C–E) would expose offline verification to file-mutation discrepancies if the underlying file changes between passes.
3. **Explicit V1 Memory Ceiling:** Reading once up to `64 MiB + 1 B` from a single `fstat`-verified regular-file descriptor caps raw stream buffer memory at **`64 MiB`** (plus bounded per-record parsed metadata for `<= 65,536` records), rejecting `>= 67,108,865`-byte streams in bounded memory without reading beyond `64 MiB + 1 B`.
