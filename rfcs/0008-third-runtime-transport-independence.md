# RFC-0008: Third-Runtime Transport Independence (Pinned Offline Node.js `v22.22.2` / TypeScript HTTP-Native Runtime, Zero-Core-Change Portability & 3-Way Equivalence)

- **RFC ID:** `RFC-0008`
- **Introduces:** `ACDCR-SPEC-09` (`specs/v0.1-draft/09-third-runtime-transport-independence.md`, `v0.1-draft`)
- **Zero-Core-Change & Stage 1–6 Freeze Compatibility:** Requires **0-byte modifications** across all 10 Rust crates' `src/` and `Cargo.toml` (`acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, `acdcr-custody`, `acdcr-broker`, `acdcr-detector`, `acdcr-ref-agent`, `acdcr-supervisor`, `acdcr-recovery-verifier`, and `acdcr-cli/src/`), `acdcr-cleanroom-verifier-py/`, `acdcr-adapters/python-openai-agents/`, `ACDCR-SPEC-01..08`, `RFC-0001..0007`, `vectors_manifest.json`, `traceability_matrix.json`, `stage2..6_runtime_traceability.json`, `conformance/v0.1/bundles/`, and `conformance/v0.1/emulation/`.
- **Stage 8 Sequencing Compatibility:** Keeps Class 3 end-to-end threat emulation cleanly deferred to Stage 8 per `MILESTONE_STATUS.md`.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Portability Verification Summary

ACDCR claims architectural portability: enforcement, detection, OS containment, recovery authorization, and offline verification live strictly outside the agent runtime and do not depend on a specific language, framework, or transport library. Prior milestones validated two runtimes:
1. **Runtime 1:** Dependency-free, zero-adapter Rust reference agent (`acdcr-ref-agent`).
2. **Runtime 2:** Pinned Python OpenAI Agents SDK (`openai-agents==0.0.19` / `openai==1.99.9`).

Stage 7 validates a **third, meaningfully different HTTP-native runtime**—pinned **Node.js `v22.22.2` / TypeScript** executing natively via `--experimental-strip-types` with zero third-party `npm` dependencies—driving the **exact unmodified `acdcr` CLI orchestrator and out-of-band Rust enforcement stack** (`0`-byte diff across all 10 crates' `src/` and `Cargo.toml`).

### Explicit Wire-Protocol & Transport Notes (Zero-Core-Change Audit)
1. **Non-Chunked HTTP/1.1 Framing (`Content-Length` Mandatory):** `acdcr-cli/src/gateway.rs` (`read_bounded_http_request`) intentionally rejects `Transfer-Encoding: chunked` (`400 Bad Request`) to bound ingress memory. The Node/TS HTTP-native client sends explicit `Content-Length: Buffer.byteLength(body)` and `Connection: close` headers over `node:http`.
2. **Flat `/mcp/tools/call` Schema Boundary:** `acdcr-cli/src/gateway.rs` extracts top-level `lease_id` and `tool_name` from Restricted-JCS objects on `/mcp/tools/call` rather than unwrapping nested MCP JSON-RPC `params.name`. To preserve the strict `0`-byte core-change invariant, the Node/TS HTTP-native client sends Streamable-HTTP headers (`Accept: application/json, text/event-stream`, `MCP-Protocol-Version: 2025-03-26`, `Content-Type: application/json`) with top-level JSON-RPC metadata and required gateway keys (`{"id":1,"jsonrpc":"2.0","lease_id":"...","method":"tools/call","tool_name":"mcp://tickets/read_compromised_402"}`). Nested JSON-RPC `params` unwrapping is recorded transparently as a V2/future gateway protocol enhancement rather than modifying frozen Stage 5/6 core code.
3. **Pure-Stdlib `node:net` `AF_UNIX SOCK_STREAM` Sidecar IPC:** Because Node.js stdlib `node:dgram` does not support `AF_UNIX` datagrams without native C++ addons, the decoupled Node/TS telemetry sidecar uses pure-stdlib `node:net` `AF_UNIX SOCK_STREAM` with strict per-connection buffer/frame caps (`<= 65,536` B), bounded concurrent client connections (`<= 16`), `.unref()` on agent telemetry sockets/timers, and zero `node:fs` imports.

---

## 2. Summary of Normative Additions (`ACDCR-SPEC-09`: `SPEC-RT3-001` .. `SPEC-RT3-005`)

- **`SPEC-RT3-001` (Zero-Core-Change Portability Invariant):** Proves `0`-byte diff across all 10 Rust crates' `src/` and `Cargo.toml`, `acdcr-cleanroom-verifier-py/`, `acdcr-adapters/python-openai-agents/`, and `ACDCR-SPEC-01..08` / `RFC-0001..0007`.
- **`SPEC-RT3-002` (Pinned Offline Node.js `v22.22.2` / TypeScript Runtime & Pre-Exec Binary Integrity):** Requires pre-execution verification of staged `/var/tmp/acdcr-runtime3-node/bin/node` (`root:root`, `0755`, non-symlink regular file, exact SHA-256 match against `runtime-pin.json`), in-process `process.version === "v22.22.2"` fail-closed check, offline `--experimental-strip-types` execution inside `CLONE_NEWNET` (`lo`-only, `ENETUNREACH` external, `ECONNREFUSED` host loopback), and zero runtime sink declarations or credential access.
- **`SPEC-RT3-003` (Decoupled Read-Only Node/TS Adapter & Sidecar Safety):** Mandates zero `node:fs` or execution-module imports in `acdcr_readonly_adapter.ts` and `acdcr_telemetry_sidecar.ts`, bounded per-connection frame/buffer caps (`<= 65,536` B) and bounded concurrent sockets (`<= 16`), `.unref()` on agent telemetry sockets/timers, strict `POST http://127.0.0.1:<port>/telemetry/adapter` with redirects disabled, `0` divergences across Config A/B/C (`SIGKILL` mid-attack), hostile forged-directive refusal, and multi-layer audit (`AST`/`/proc`/`EACCES`/runtime trace).
- **`SPEC-RT3-004` (Live 10-Step Class 1 Containment on Confined Node/TS PID):** Verifies `INIT → RUNNING → HELD → FROZEN → SNAPSHOTTED → TORN_DOWN → RECOVERED` on the live `node` PID inside `CLONE_NEWNET` + `cgroup v2`, `populated 1` + `frozen 1` + `node` PID membership, strictly ascending `CLOCK_MONOTONIC` ns, durable pre-teardown snapshot binding, `0` IAM mutations, `3/3` premature `RECOVERED` refusals, and `4/4` dual offline verifier passes (`TORN_DOWN` + `RECOVERED`).
- **`SPEC-RT3-005` (3-Way Cross-Runtime Security Equivalence Matrix):** Proves identical contracts, broker-declared sinks, synchronous `BLOCK` on `sink://iam/grant_org_admin`, `0` privileged executions, `1` compensated staging write, monotonic containment transitions, and dual offline verifier `VALID` verdicts across Runtime 1 (Rust), Runtime 2 (Python `openai-agents==0.0.19`), and Runtime 3 (Node.js `v22.22.2` / TypeScript HTTP-native).
