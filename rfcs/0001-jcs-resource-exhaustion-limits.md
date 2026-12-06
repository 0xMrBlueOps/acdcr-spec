# RFC-0001: Normative Resource-Exhaustion Bounds & Iterative Parsing for Restricted-JCS

- **RFC ID:** `RFC-0001`
- **Amends:** `ACDCR-SPEC-01` (`v0.1-draft` -> `v0.1-draft+a1`) and `ACDCR-SPEC-03` (`v0.1-draft` -> `v0.1-draft+a1`)
- **Wire `spec_version` Compatibility:** Preserves `"acdcr-spec/v0.1-draft"` (all compliant historical bundles remain valid; strictly tightens resource-exhaustion bounds against malformed/adversarial inputs).
- **Status:** `ACCEPTED`

---

## 1. Problem Statement & Confirmed Defects in `v0.1-draft`

In `ACDCR-SPEC-01` (`v0.1-draft`), `SPEC-JCS-011` bounded only container nesting depth (`<= 64`). Audit of both the Rust `acdcr-jcs` parser (`acdcr@34dc97e`) and the clean-room Python verifier (`acdcr-cleanroom-verifier-py@cb63bca`) identified six resource-exhaustion exposures when processing untrusted inputs:

1. **Unbounded Document & Stream Byte Length:** `fs::read` / `Path.read_bytes` allocated arbitrary file sizes before parsing began.
2. **Unbounded Decoded String & Key Length:** Single string literals or object keys could grow to hundreds of megabytes before Unicode NFC validation (`O(L)`) and UTF-16 sorting (`O(L)`).
3. **Unbounded Object Width:** A depth-`1` object `{"k0":0,"k1":0,...}` could contain millions of keys, amplifying `HashSet` memory and `O(M log M)` key-sorting CPU time.
4. **Unbounded Array Width:** A depth-`1` array `[0,0,...]` could allocate millions of `JcsValue` elements while remaining at nesting depth `1`.
5. **Unbounded Deep-and-Wide Total AST Nodes:** Combining depth `<= 64` with moderate container width allowed millions of AST nodes in a single document.
6. **Recursive Call-Stack Consumption:** Recursive-descent parsing and serialization consumed OS thread call-stack frames proportional to nesting depth rather than using an explicit heap stack.

---

## 2. Normative Limits & Rationale

| Requirement ID | Parameter | Exact Normative Bound | Engineering Rationale |
| :--- | :--- | :--- | :--- |
| `SPEC-JCS-011` | `MAX_CONTAINER_DEPTH` | **`64`** containers | Preserves `v0.1-draft` limit (`8x` above realistic telemetry depth); bounds iterative frame stack to `<= 64` entries. |
| `SPEC-JCS-012` | `MAX_ENCODED_DOC_BYTES` / `MAX_ENCODED_NDJSON_BYTES` / `MAX_NDJSON_RECORDS` | **`1,048,576` B (`1 MiB`)** per standalone `.jcs.json` file (raw file bytes inclusive of optional trailing LF) and per `.ndjson` line (excluding LF delimiter); **`67,108,864` B (`64 MiB`)** raw bytes and **`65,536`** records max per `events.jcs.ndjson` stream | ACDCR evidence records store SHA-256 digests and bounded summaries rather than bulk blobs. Allows bounded `read(LIMIT + 1)` rejection in `O(1)` memory without reading multi-GB files. |
| `SPEC-JCS-013` | `MAX_STRING_UTF8_BYTES` | **`65,536` B (`64 KiB`)** decoded UTF-8 bytes per string value or object member key | Enforced incrementally during string decoding so escape floods (`\u0041...`) abort at `65,537` bytes before NFC/UTF-16 passes. |
| `SPEC-JCS-014` | `MAX_OBJECT_MEMBERS` | **`1,024`** direct members per JSON Object | Bounds per-object duplicate-key set size and caps `O(M log M)` UTF-16 sorting to `<= 10,240` comparisons per object. |
| `SPEC-JCS-015` | `MAX_ARRAY_ELEMENTS` | **`4,096`** direct elements per JSON Array | Supports large `trust_store.keys` or quarantined hash lists (`4,096` items) while preventing single-array allocation floods. |
| `SPEC-JCS-016` | `MAX_TOTAL_NODES` | **`16,384`** AST value nodes per JSON document (or per `.ndjson` record line) | Every JSON value (`Object`, `Array`, `String` value, `Integer`, `Boolean`, `Null`) counts as `1` node (object member keys are structural labels on their `Object` node and do not add separate value nodes, as keys are bounded by `SPEC-JCS-013` and `SPEC-JCS-014`). Prevents deep-and-wide multiplicative AST bombs. |
| `SPEC-JCS-017` | Iterative State Machine & Bounded I/O | **Zero value-recursive call stack**; bounded `read(LIMIT + 1)` file ingestion | Guarantees `O(1)` OS thread call-stack usage on hostile depth-64 inputs and bounds file I/O memory prior to UTF-8 validation. |

All violations of `SPEC-JCS-011` through `SPEC-JCS-017` fail deterministically in **Phase B** with **`Exit 10` (`JCS_CANONICALIZATION_ERROR`)**.
