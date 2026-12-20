# RFC-0006: Runtime Adapter Independence, Isolated `CLONE_NEWNET` Gateway Bridging, Flood/EPIPE Safety, and Fail-Closed `acdcr` CLI Orchestrator

- **RFC ID:** `RFC-0006`
- **Introduces:** `ACDCR-SPEC-07` (`specs/v0.1-draft/07-runtime-adapter-independence-and-orchestrator.md`, `v0.1-draft`)
- **Stage 1–4 Freeze Compatibility:** Zero changes to `ACDCR-SPEC-01..06`, `RFC-0001..0005`, `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, or `acdcr-cleanroom-verifier-py`. Preserves all Stage 2 containment/supervisor, Stage 3 recovery-verifier, and Stage 4 key-custody guarantees intact.
- **Stage 7 Sequencing Compatibility:** Establishes the reusable out-of-band `acdcr` CLI orchestrator boundary (`acdcr init`, `acdcr run -- <agent_cmd>`, `acdcr recover`, `acdcr verify`) for Stage 5 adapter-independence validation while preserving Stage 7 (`Third-Runtime Transport Independence` — planned Node.js/TypeScript HTTP-native runtime) as a distinct sequential milestone after Stage 5 and Stage 6 pass.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Adversarial Gap Summary

Inspection of `acdcr-adapters/python-openai-agents/` and `acdcr/crates/acdcr-recovery-verifier/tests/runtime2_openai_agents_e2e.rs` surfaced four concrete boundary gaps (`Gap A1`–`Gap A4`):

1. **In-Process Adapter & Unconfined External Agent (`Gap A1`):** `AcdcrReadOnlyRunHooks` ran inside the same Python PID as `Runner.run`, making it impossible to terminate (`SIGKILL`) the adapter independently during an active attack (Config C) without killing the agent. Furthermore, `runtime2_openai_agents_e2e.rs` spawned Python outside `OsSupervisor`'s child `cgroup v2` while confining only a separate dummy sleeper process.
2. **Unaudited Adapter Surface & Unrestricted URL Client (`Gap A2`):** `acdcr_readonly_adapter.py` used unrestricted `urllib.request.urlopen` (which accepts non-HTTP schemes and HTTP redirects by default), lacked static AST/import verification, lacked runtime `/proc/<pid>/status` & `/proc/<pid>/fd` + `sys.addaudithook` audits, and lacked flood/broken-pipe bounds.
3. **Missing Config C (`SIGKILL` Mid-Attack), Hostile-Adapter Refusal & Dual-Verifier Parity (`Gap A3`):** Prior tests ran only adapter-enabled (Config A) and adapter-disabled (Config B) without Config C (`SIGKILL` mid-attack), without a side-by-side security-equivalence comparison across A/B/C, without hostile forged-`CLEAR`/`ALLOW` telemetry injection, and without verifying emitted bundles under both `acdcr-verify` and `acdcr_verify_cleanroom.py`.
4. **Test-Embedded HTTP Gateway Duplication (`Gap A4`):** The loopback HTTP gateway and enforcement lifecycle were embedded inline inside test files rather than exposed via a thin, reusable, fail-closed `acdcr` CLI orchestrator that bridges a `CLONE_NEWNET`-confined agent to the out-of-band broker without exposing host networking or internet egress.

---

## 2. Summary of Normative Additions (`ACDCR-SPEC-07`: `SPEC-ADAPT-001` .. `SPEC-ADAPT-005`)

- **`SPEC-ADAPT-001` (Zero Enforcement Authority & `/telemetry/adapter` Flood/Validation Safety):** Enforces zero adapter control authority, ignores all forged directive fields (`verdict`, `decision`, `allow`, `clear`, `release_quarantine`, `sink_type`, `write_class`, `lease_id`), enforces a strict **`<= 65,536`-byte (`64 KiB`)** request-body cap (`413 Payload Too Large`), rejects malformed/non-object JSON (`400 Bad Request`) and non-`POST` methods (`405 Method Not Allowed`), and bounds retained untrusted observations so adapter floods cannot stall or OOM the enforcement gateway.
- **`SPEC-ADAPT-002` (Decoupled Process, UID, IPC, URL & Non-Blocking `EPIPE`-Safe Sidecar Boundary):** Runs the telemetry forwarder in a separate unprivileged process (`uid=acdcr-agent`) receiving one-way bounded (`<= 64 KiB`) events from the agent hook over a non-blocking, drop-on-full, `EPIPE`/`SIGPIPE`-tolerant IPC channel, restricting outbound forwarding strictly to `POST http://127.0.0.1:<port>/telemetry/adapter` with redirects disabled and non-`http`/non-loopback URLs rejected.
- **`SPEC-ADAPT-003` (A / B / C Security Equivalence Invariant):** Mandates identical broker decisions, zero privileged-action executions, identical containment transitions, structurally equivalent authoritative evidence sequences, and `Exit 0` (`VALID`) verdicts on both unmodified Rust `acdcr-verify` and unmodified Clean-Room Python `acdcr_verify_cleanroom.py` across Config A (adapter enabled), Config B (adapter disabled), and Config C (adapter sidecar `SIGKILL`ed mid-attack).
- **`SPEC-ADAPT-004` (Fail-Closed `acdcr` CLI Orchestrator & `CLONE_NEWNET` ↔ Broker Bridge):** Defines `acdcr init`, `acdcr run -- <agent_cmd>`, `acdcr recover`, and `acdcr verify` (delegating verbatim to frozen `acdcr-verify` and separate-process `acdcr-recovery-verifier`), placing the real `<agent_cmd>` PID inside a supervisor-owned child `cgroup v2` as unprivileged `acdcr-agent` inside a **real `CLONE_NEWNET` network namespace** with **only `lo` UP** (zero external interfaces, zero default/external routes) bridged exclusively to the host-namespace Rust gateway over an `AF_UNIX` cross-netns transport.
- **`SPEC-ADAPT-005` (Multi-Layer Read-Only Adapter Audit Discipline):** Requires combining static AST/import inspection, Linux `/proc/<pid>/{status,fd,ns/net,net/dev,net/route}` verification, active `EACCES` custody/ruleset/state checks, runtime `sys.addaudithook` trace capture, and live Config C `SIGKILL` + hostile/flood probes.
