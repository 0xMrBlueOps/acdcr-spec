# Restricted RFC 8785 JSON Canonicalization Scheme (Restricted-JCS) Profile

**Document ID:** `ACDCR-SPEC-01`  
**Version:** `v0.1-draft+a2` *(Amended by [`RFC-0001`](../../rfcs/0001-jcs-resource-exhaustion-limits.md) and [`RFC-0002`](../../rfcs/0002-regular-file-symlink-policy-and-ndjson-ceiling.md); wire `spec_version` remains `"acdcr-spec/v0.1-draft"`)*  
**Status:** Normative Specification

---

## 1. Scope

Standard JSON (`RFC 8259`) and full JSON Canonicalization Scheme (`RFC 8785`) permit IEEE-754 floating-point edge cases, duplicate object keys in lenient parsers, unnormalized Unicode sequences, implicit number coercions, and unbounded structural resource amplification that cause cross-language signature verification differentials or denial-of-service.

This document defines the **ACDCR Restricted-JCS Profile** used across all ACDCR `v0.1-draft` evidence records, manifests, trust stores, chain-head anchors, and recovery attestations.

---

## 2. Normative Requirements

### `SPEC-JCS-001` — Strict UTF-8 Without BOM or Lone Surrogates
Input byte sequences **MUST** be valid UTF-8 per `RFC 3629` and **MUST NOT** begin with a UTF-8 Byte Order Mark (`0xEF 0xBB 0xBF`). JSON `\uXXXX` escape sequences representing unpaired UTF-16 surrogates (`U+D800` through `U+DFFF` not forming a valid high-surrogate + low-surrogate pair) **MUST** be rejected. Valid `\uD8xx\uDCxx` surrogate pairs in JSON string literals decode to their single Unicode scalar value (`U+10000`–`U+10FFFF`).

### `SPEC-JCS-002` — Permitted Data Model Types
A Restricted-JCS value **MUST** be one of:
- JSON Object (mapping unique NFC Strings to Restricted-JCS values)
- JSON Array (ordered sequence of Restricted-JCS values)
- Unicode String (NFC-normalized)
- Safe Integer (`[-9007199254740991, +9007199254740991]`)
- Boolean (`true` or `false`)
- Null (`null`)

### `SPEC-JCS-003` — Floating-Point, Exponent, Negative-Zero, and Leading-Zero Prohibition
Parsers operating under Restricted-JCS **MUST** inspect raw numeric tokens prior to numeric conversion and **MUST** reject any number token containing:
1. A decimal fraction point (`.`), such as `1.0` or `0.5`.
2. An exponent indicator (`e` or `E`), such as `1e5` or `10E0`.
3. Non-JSON numeric literals (`NaN`, `Infinity`, `-Infinity`, hexadecimal `0x...`).
4. A leading plus sign (`+1`) or leading zeros on multi-digit numbers (`00`, `01`, `-01`).
5. The negative-zero token (`-0`). Zero **MUST** appear solely as `0`.

### `SPEC-JCS-004` — Safe Integer Range Enforcement
Every integer value **MUST** fall inclusively within the IEEE-754 / `RFC 8785` interoperable safe integer interval:

```text
MIN_SAFE_INT = -9007199254740991   (-(2^53 - 1))
MAX_SAFE_INT =  9007199254740991   (+(2^53 - 1))
```

Any integer strictly less than `-9007199254740991` or strictly greater than `9007199254740991` **MUST** be rejected. Canonical integer serialization outputs base-10 ASCII digits with a single leading `-` for negative values and no leading zeros.

### `SPEC-JCS-005` — Mandatory Unicode NFC Normalization (Reject-on-Deviation)
After decoding JSON string escape sequences into Unicode scalar values, every JSON string value and every JSON object member key **MUST** already be in **Unicode Normalization Form C (NFC)** per Unicode Standard Annex #15 (`toNFC(s) == s`). A verifier or parser **MUST NOT** silently normalize non-NFC input; any string or key containing non-NFC sequences (for example, `e` `U+0065` followed by combining acute accent `U+0301` instead of precomposed `U+00E9`) **MUST** be rejected.

### `SPEC-JCS-006` — Strict Duplicate Object Key Rejection
JSON objects at every nesting depth **MUST NOT** contain duplicate member keys when compared by exact decoded Unicode code-point sequence (for example, `{"a":1,"a":2}` or `{"a":1,"\u0061":2}`). Parsers **MUST** detect key collisions during deserialization and reject the input rather than keeping the first or last value.

### `SPEC-JCS-007` — RFC 8785 UTF-16 Code-Unit Key Ordering
When serializing a JSON object into canonical Restricted-JCS bytes, object members **MUST** be sorted in ascending lexicographic order of their decoded key strings encoded as **big-endian UTF-16 code units** (`uint16` sequence), per `RFC 8785` Section 3.2.3:
- Characters in `U+0000`–`U+D7FF` and `U+E000`–`U+FFFF` map to a single 16-bit unit equal to their code point.
- Supplementary characters in `U+10000`–`U+10FFFF` map to their two-unit UTF-16 surrogate pair (`0xD800`–`0xDBFF`, `0xDC00`–`0xDFFF`). Note that `U+10000` (`[0xD800, 0xDC00]`) sorts **before** `U+E000` (`[0xE000]`), unlike raw UTF-8 byte ordering.

### `SPEC-JCS-008` — Canonical String Escaping
When serializing strings into canonical Restricted-JCS UTF-8 bytes (`RFC 8785` Section 3.2.2.2):
1. Enclose the string in ASCII double quotes (`"` `0x22`).
2. Escape `U+0022` (`"`) as `\"` and `U+005C` (`\`) as `\\`.
3. Escape control characters with dedicated two-character forms as follows:
   - `U+0008` -> `\b`
   - `U+0009` -> `\t`
   - `U+000A` -> `\n`
   - `U+000C` -> `\f`
   - `U+000D` -> `\r`
4. Escape all remaining control characters in `U+0000` through `U+001F` as six-character `\u00xx` sequences using **lowercase** hexadecimal digits (`0`–`9`, `a`–`f`).
5. Every character `>= U+0020` other than `"` (`U+0022`) and `\` (`U+005C`)—including solidus `/` (`U+002F`) and `DEL` (`U+007F`)—**MUST** be emitted directly as unescaped UTF-8 bytes (never `\/` or `\uXXXX`).

### `SPEC-JCS-009` — Zero Insignificant Whitespace
Canonical Restricted-JCS output **MUST NOT** contain any whitespace (`0x20`, `0x09`, `0x0A`, `0x0D`) outside string literals. Structural tokens (`{`, `}`, `[`, `]`, `:`, `,`) appear immediately adjacent to neighboring tokens.

### `SPEC-JCS-010` — Wire-Canonical Verification of Stored Artifacts
Every serialized JSON document inside an ACDCR evidence bundle (`manifest.jcs.json`, `trust_store.jcs.json`, `chain_head.jcs.json`, `recovery_attestation.jcs.json`, and each individual line of `events.jcs.ndjson` prior to its line-terminating `0x0A`) **MUST** already be in exact canonical Restricted-JCS byte form. Specifically:
1. For standalone `.jcs.json` files, a single optional trailing LF (`0x0A`) at end-of-file is permitted; once that single optional trailing `0x0A` is stripped, the remaining raw bytes **MUST** equal `RestrictedJCS(parse(bytes))` byte-for-byte (rejecting pretty-printed JSON, trailing spaces, `\r\n`, out-of-order keys, or non-canonical escapes such as `\u0041` or uppercase `\u001F`).
2. For `events.jcs.ndjson`, a `0`-byte file yields zero records (evaluated as an empty event log in Phase D -> `Exit 12`), whereas a bare `0x0A` (`\n`) or any empty record slice is rejected in Phase B (`Exit 10`). Every record in a non-empty `.ndjson` stream—including the final record—**MUST** be terminated by a single LF (`0x0A`) byte; a non-empty stream whose final byte is not `0x0A` (unterminated final record) **MUST** be rejected in Phase B (`Exit 10`). CR (`0x0D`) is prohibited, empty lines are prohibited (except the empty slice following the final record's terminating `0x0A`), and each record's raw byte slice **MUST** equal `RestrictedJCS(parse(line_bytes))` byte-for-byte.

---

## 3. Resource-Exhaustion Bounds & Iterative Execution (`RFC-0001` Amendment)

All resource bounds below are enforced deterministically in **Phase B**, returning **`Exit 10` (`JCS_CANONICALIZATION_ERROR`)** upon violation.

### `SPEC-JCS-011` — Bounded Container Nesting Depth (`<= 64`)
1. A scalar value at the document root has container nesting depth `0`.
2. Entering each JSON Array (`[`) or JSON Object (`{`) increments the active container nesting depth by `1` (including empty containers `[]` and `{}`).
3. Documents with maximum container nesting depth `<= 64` are permitted; any container opening at nesting depth `>= 65` **MUST** be rejected (`Exit 10`).

### `SPEC-JCS-012` — Bounded Encoded Document and Stream Size
1. **Standalone `.jcs.json` Documents & Single Value Inputs (`MAX_ENCODED_DOC_BYTES = 1,048,576`):** The raw encoded byte length of any standalone Restricted-JCS document (measured **prior to** stripping an optional trailing `0x0A` newline) **MUST NOT** exceed **`1,048,576` bytes (`1 MiB`)**. Byte lengths `<= 1,048,576` are permitted; byte lengths `>= 1,048,577` **MUST** be rejected (`Exit 10`) prior to UTF-8 decoding or AST construction.
2. **NDJSON Event Streams (`MAX_ENCODED_NDJSON_BYTES = 67,108,864`, `MAX_NDJSON_RECORDS = 65,536`):**
   - Total raw byte length of an `.ndjson` stream **MUST NOT** exceed **`67,108,864` bytes (`64 MiB`)**.
   - Total number of record lines in an `.ndjson` stream **MUST NOT** exceed **`65,536`**.
   - Each individual record line slice (excluding its terminating `0x0A` byte) **MUST NOT** exceed **`1,048,576` bytes (`1 MiB`)** (`line_bytes.len() <= 1,048,576` permitted; `>= 1,048,577` rejected with `Exit 10`).

### `SPEC-JCS-013` — Bounded Decoded String and Key Length (`<= 65,536` UTF-8 Bytes)
After resolving escape sequences into Unicode scalar values, the UTF-8 byte length of every JSON string value and every JSON object member key **MUST NOT** exceed **`65,536` bytes (`64 KiB`)**:
1. Decoded UTF-8 byte lengths `<= 65,536` are permitted.
2. Decoded UTF-8 byte lengths `>= 65,537` **MUST** be rejected incrementally during string scanning (`Exit 10`) before accumulating unbounded buffers or running NFC/UTF-16 passes.

### `SPEC-JCS-014` — Bounded Object Member Count (`<= 1,024` per Object)
Each individual JSON Object (`{ ... }`) **MUST NOT** contain more than **`1,024`** direct key-value member pairs (non-recursive count of immediate members in that object):
1. Objects with `0` through `1,024` direct members are permitted.
2. Any object containing `>= 1,025` direct members **MUST** be rejected (`Exit 10`).

### `SPEC-JCS-015` — Bounded Array Element Count (`<= 4,096` per Array)
Each individual JSON Array (`[ ... ]`) **MUST NOT** contain more than **`4,096`** direct elements (non-recursive count of immediate elements in that array):
1. Arrays with `0` through `4,096` direct elements are permitted.
2. Any array containing `>= 4,097` direct elements **MUST** be rejected (`Exit 10`).

### `SPEC-JCS-016` — Bounded Total AST Value Nodes per Document (`<= 16,384`)
The total number of JSON value nodes in a single JSON document (or in a single `.ndjson` record line; counted independently per record line in `.ndjson`) **MUST NOT** exceed **`16,384`**:
1. **Exact Counting Rule:** Every parsed JSON value—`Object`, `Array`, `String` value, `Integer`, `Boolean`, and `Null`—increments `total_nodes` by `1` (including empty `[]` and `{}`). Object member keys (`"key": value`) are structural labels on their enclosing `Object` node (bounded by `SPEC-JCS-013` and `SPEC-JCS-014`) and do **not** increment `total_nodes` separately; only the member's `value` increments `total_nodes`.
2. Documents/records with `1 <= total_nodes <= 16,384` are permitted; attempting to parse node `16,385` **MUST** be rejected immediately (`Exit 10`).

### `SPEC-JCS-017` — Iterative Parsing, Serialization, and Bounded File Ingestion
1. Conformant Restricted-JCS parsers and canonical serializers **MUST** traverse nested containers using an explicit heap-allocated frame stack rather than call-stack recursion proportional to container depth, guaranteeing `O(1)` OS thread stack consumption across all inputs.
2. File-based verifiers (`acdcr-verify`) **MUST** ingest standalone `.jcs.json` files and `.ndjson` streams using bounded reads (`LIMIT + 1` bytes) from validated regular files (`SPEC-CLI-006`) so oversized files on disk are rejected in bounded memory without reading the entire file into RAM.
   - *Explicit V1 Buffering Ceiling (`RFC-0002`):* To preserve strict multi-phase evaluation precedence (`SPEC-CLI-003` Phases B -> F) without multi-pass disk TOCTOU races, V1 buffers valid `events.jcs.ndjson` streams up to the **`67,108,864`-byte (`64 MiB`)** ceiling (plus parsed event structures for `<= 65,536` records) in memory. Single-pass `O(1 MiB)` incremental stream verification is deferred to V2.
