# Restricted RFC 8785 JSON Canonicalization Scheme (Restricted-JCS) Profile

**Document ID:** `ACDCR-SPEC-01`  
**Version:** `v0.1-draft`  
**Status:** Normative Specification

---

## 1. Scope

Standard JSON (`RFC 8259`) and full JSON Canonicalization Scheme (`RFC 8785`) permit IEEE-754 floating-point edge cases, duplicate object keys in lenient parsers, unnormalized Unicode sequences, and implicit number coercions that cause cross-language signature verification differentials.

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
2. For `events.jcs.ndjson`, a `0`-byte file yields zero records (evaluated as an empty event log in Phase D -> `Exit 12`), whereas a bare `0x0A` (`\n`) or any empty record slice is rejected in Phase B (`Exit 10`). Non-empty records are separated by a single LF (`0x0A`), CR (`0x0D`) is prohibited, empty lines are prohibited (except the empty slice following a single trailing `0x0A` after the final record), and each record's raw byte slice **MUST** equal `RestrictedJCS(parse(line_bytes))` byte-for-byte.

### `SPEC-JCS-011` — Bounded Container Nesting Depth (`<= 64`)
To prevent stack-exhaustion denial-of-service and parser-depth differentials across runtimes, Restricted-JCS enforces a maximum container nesting depth of **64**:
1. A scalar value at the document root has container nesting depth `0`.
2. Entering each JSON Array (`[`) or JSON Object (`{`) increments the active container nesting depth by `1` (including empty containers `[]` and `{}`).
3. Documents with maximum container nesting depth `<= 64` are permitted; any container opening at nesting depth `>= 65` **MUST** be rejected in Phase B (`Exit 10`).
