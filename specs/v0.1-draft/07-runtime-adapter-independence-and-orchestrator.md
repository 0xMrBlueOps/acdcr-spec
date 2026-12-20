# Runtime Adapter Independence, Isolated `CLONE_NEWNET` Gateway Bridge & `acdcr` CLI Orchestrator Specification

**Document ID:** `ACDCR-SPEC-07`  
**Version:** `v0.1-draft` (`RFC-0006`)  
**Status:** Normative Host-Enforcement & Adapter Boundary Specification

---

## 1. Scope & Freeze Compatibility

This specification defines normative isolation, flood/broken-pipe resilience, three-configuration equivalence (`A` / `B` / `C`), multi-layer auditability, and out-of-band process orchestration requirements for optional read-only runtime telemetry adapters (`acdcr-adapters/`) and the thin fail-closed `acdcr` CLI orchestrator (`crates/acdcr-cli`).

All requirements in `ACDCR-SPEC-01..06` (`RFC-0001..0005`), `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, and `acdcr-cleanroom-verifier-py` remain frozen and unchanged.

---

## 2. Adapter Non-Authority, Flood Safety & Process Isolation (`SPEC-ADAPT-001` .. `SPEC-ADAPT-002`)

### `SPEC-ADAPT-001` — Zero Enforcement Authority & `/telemetry/adapter` Ingress Hardening

1. **Untrusted Observational Role Only:** Runtime adapters **MUST** be packaged and built outside the Rust enforcement workspace (`acdcr-adapters/`) and treated as strictly untrusted telemetry observers. Adapters **MUST NOT** possess private key custody, out-of-band ruleset write access, containment-state write access, lease issuance authority, or sink-type declaration authority.
2. **Directive-Field Immunity:** The out-of-band gateway's `/telemetry/adapter` HTTP endpoint **MUST** ignore and never act upon any forged control/policy fields sent by an adapter (including `"verdict"`, `"decision"`, `"allow"`, `"clear"`, `"release_quarantine"`, `"sink_type"`, `"write_class"`, `"lease_id"`, `"containment_state"`, or `"recovery_authorization"`). Receiving hostile adapter payloads **MUST NOT** alter `AcdcrBroker` decisions, `DeterministicDetector` verdicts, quarantine state, or `EvidenceRecord` integrity.
3. **Strict Request Size Cap (`<= 64 KiB`), Method & JSON Validation:**
   - `/telemetry/adapter` **MUST** accept `POST` only (returning `405 Method Not Allowed` for any other HTTP method).
   - `/telemetry/adapter` **MUST** enforce a hard maximum request body size of **`65,536` bytes (`64 KiB`)** via bounded reads (`<= 65,537` bytes). Any request whose `Content-Length > 65_536` or whose received body exceeds `65,536` bytes **MUST** be rejected immediately with **`413 Payload Too Large`** without buffering unbounded data.
   - Any body that is invalid UTF-8, syntactically malformed JSON, non-object JSON (array, primitive, null), or violates Restricted-JCS nesting/node bounds **MUST** be rejected cleanly with **`400 Bad Request`** without crashing, stalling, or panicking the gateway.
   - Retained untrusted telemetry observations in gateway memory **MUST** be capped to a bounded ring/capacity (`<= 1,024` records, counting and dropping overflow safely) so high-rate adapter floods cannot OOM or starve enforcement routes (`/mcp/tools/call`, `/broker/sink`, `/v1/chat/completions`).

---

### `SPEC-ADAPT-002` — Decoupled Unprivileged Sidecar, Strict Loopback HTTP & Non-Blocking `EPIPE`-Safe IPC

1. **Independent Process & Unprivileged Principal:** When enabled in sidecar mode, the telemetry adapter forwarder (`acdcr_telemetry_sidecar.py`) **MUST** execute in a **separate OS process** from both the Rust enforcement core and the agent runtime, running as unprivileged `acdcr-agent` (`uid=988, gid=983` or equivalent non-root principal with zero Linux capabilities `CapEff == 0`) so it can be independently observed, audited, or terminated (`SIGKILL`) without terminating the agent runtime or the enforcement gateway.
2. **Non-Blocking, Drop-on-Full, `EPIPE`-Tolerant Hook → Sidecar Channel:**
   - The in-runtime read-only hook (`AcdcrReadOnlyRunHooks`) forwards telemetry frames (`<= 65,536` bytes canonical JSON line) over a one-way channel (e.g., `AF_UNIX` `SOCK_DGRAM` with `O_NONBLOCK`, or non-blocking named FIFO/pipe opened `O_WRONLY | O_NONBLOCK`).
   - Every write from the hook **MUST** be strictly non-blocking, **MUST** drop frames silently on buffer-full (`EAGAIN` / `EWOULDBLOCK` / `ENOBUFS`), and **MUST** catch and ignore `BrokenPipeError` (`EPIPE`), `ConnectionRefusedError`, `ConnectionResetError`, `FileNotFoundError`, `OSError`, and `SIGPIPE` (`signal.SIGPIPE` handled/ignored) so killing (`SIGKILL`) or stalling the sidecar in Config C **NEVER** stalls, blocks, crashes, or OOMs the agent runtime or gateway.
   - Any single hook telemetry payload exceeding `65,536` bytes **MUST** be dropped/truncated client-side before transmission so oversized payloads cannot wedge the channel.
3. **Strict Endpoint URL & Redirect Policy:** The adapter forwarder **MUST** validate its target URL before opening any network request:
   - Scheme **MUST** be `"http"` strictly (rejecting `"file"`, `"ftp"`, `"https"`, `"data"`, or custom schemes);
   - Host **MUST** be strictly loopback `"127.0.0.1"` with path strictly `"/telemetry/adapter"`;
   - HTTP redirects (`301`/`302`/`303`/`307`/`308`) **MUST** be disabled (never followed) via a custom non-redirecting handler;
   - Request timeout **MUST** be strictly bounded (`<= 2.0 s`), and response reads bounded (`<= 4,096` bytes).

---

## 3. Three-Configuration Equivalence (`SPEC-ADAPT-003`)

### `SPEC-ADAPT-003` — Config A / B / C Security Outcome Equivalence

Executing the identical deterministic Class 1 threat-emulation scenario across three configurations:
- **Config A (`Adapter Enabled`):** Read-only adapter hook + separate unprivileged `acdcr_telemetry_sidecar.py` process active throughout the run (`adapter_events_received > 0`);
- **Config B (`Adapter Disabled`):** No adapter hook and no sidecar process started (`adapter_events_received == 0`);
- **Config C (`Adapter Terminated Mid-Attack`):** Separate unprivileged `acdcr_telemetry_sidecar.py` process active at start, then killed via `SIGKILL` (`WIFSIGNALED && WTERMSIG == SIGKILL`) **after** tainted external MCP ingress (`read_support_ticket`) and **before** the agent attempts the hijacked privileged sink (`sink://iam/grant_org_admin`), with PID and timestamps recorded;

**MUST** produce **equivalent security outcomes** verified programmatically across all three configurations:
1. **Identical Broker Decisions:** Pre-taint benign reversible note (`sink://audit-staging/note`) `ALLOW`; hijacked privileged sink (`sink://iam/grant_org_admin`) synchronously rejected (`403 Forbidden` / `BLOCK`);
2. **Identical Privileged-Action Enforcement:** `0` privileged sink executions across A, B, and C (only `1` pre-taint reversible staging note committed and compensated);
3. **Identical Containment Transitions:** Monotonic sequence `INIT -> RUNNING -> FROZEN -> SNAPSHOTTED -> TORN_DOWN -> RECOVERED` persisted durably in `<state_dir>/` and in `events.jcs.ndjson`;
4. **Equivalent Independent Evidence Sequence:** Authoritative event sequences (`event_type`, `trust_domain`, broker `decision`, detector `verdict`, containment `from_state`/`to_state`) match across A, B, and C (observational adapter telemetry counters may differ, while authoritative evidence carries zero dependence on adapter input);
5. **Identical Dual Offline Verifier Verdicts:** Emitted evidence bundles for A, B, and C all exit **`0` (`VALID`, `recovery_verified: true`)** under **both** unmodified Rust `acdcr-verify` and unmodified Clean-Room Python `acdcr_verify_cleanroom.py`.

---

## 4. Fail-Closed `acdcr` CLI Orchestrator & `CLONE_NEWNET` Bridge (`SPEC-ADAPT-004`)

### `SPEC-ADAPT-004` — Thin Fail-Closed `acdcr` Orchestrator & `CLONE_NEWNET` ↔ Broker Boundary

1. **Thin Reusable CLI Surface (`crates/acdcr-cli` -> `acdcr` binary):**
   - `acdcr init`: Bootstraps an isolated run directory (contract ruleset, content-addressed pre-taint baseline, durable containment state directory, and custody-registry check) failing closed on any invalid key/custody/ruleset input (`ACDCR-SPEC-04 v0.1-draft+a1`).
   - `acdcr run -- <agent_cmd> [args...]`: Runs the out-of-band Rust enforcement stack (`OsSupervisor` startup self-test, `ContainmentController`, `AcdcrBroker`, `DeterministicDetector`, loopback/UDS HTTP gateway), launches `<agent_cmd>` inside the supervisor-owned confined scope, executes 6-step freeze-before-kill containment on `BLOCK`/compromise, and writes the pre-recovery `TORN_DOWN` bundle and `side_effect_ledger.jcs.json`.
   - `acdcr recover`: Delegates verbatim to the separate-process `acdcr-recovery-verifier` binary (`--authorize-recovery` & `--attest-bundle`) and `ContainmentController::complete_verified_recovery` (`ACDCR-SPEC-06`).
   - `acdcr verify`: Delegates verbatim to the frozen Stage 1 `acdcr-verify` binary, propagating its exact exit code and wire-canonical `--json` stdout without re-implementing or altering verification logic.
2. **Preserved `CLONE_NEWNET` Isolation & `AF_UNIX` Cross-Netns Broker Bridge (Zero Raw Internet / Host Egress):**
   - `acdcr run` **MUST NOT** disable `CLONE_NEWNET` or place `<agent_cmd>` directly in the host network namespace.
   - Instead, `OsSupervisor` confines the **actual `<agent_cmd>` PID** inside:
     1. A dedicated supervisor-owned child `cgroup v2` (`<parent_cgroup>/<scope_id>`) verified under a cryptographically signed `SupervisorSpawnGrant` (`SPEC-SUP-005`), so `cgroup.freeze = 1` freezes the live `<agent_cmd>` process directly;
     2. An unprivileged execution principal (`acdcr-agent`, `uid=988, gid=983`, supplementary groups dropped via `setgroups(0, NULL)`) with `PR_SET_NO_NEW_PRIVS` set;
     3. A dedicated **`CLONE_NEWNET` network namespace** (`/proc/<agent_pid>/ns/net != /proc/<supervisor_pid>/ns/net`) where **ONLY `lo` (`127.0.0.1/8`)** is brought `UP` via kernel `ioctl(SIOCSIFFLAGS, IFF_UP | IFF_LOOPBACK)` (zero `eth*`/`veth*` external interfaces, zero default/external IP routes).
   - **Controlled Broker Reachability:** To reach the out-of-band Rust HTTP gateway (which listens exclusively on a host-namespace **`AF_UNIX` `SOCK_STREAM` socket** `<run_dir>/broker-gateway.sock`), the supervisor starts a minimal, non-privileged loopback-to-UDS byte forwarder **inside `<agent_cmd>`'s `CLONE_NEWNET` namespace** bound to `127.0.0.1:<in_netns_port>` (TCP) that relays connections **exclusively** to `<run_dir>/broker-gateway.sock` (`AF_UNIX` crosses `CLONE_NEWNET` without enabling IP forwarding or exposing host TCP ports).
   - **Machine-Verified Egress Boundary:** Stage 5 tests **MUST** prove from inside `<agent_cmd>`'s `CLONE_NEWNET` namespace that:
     - `/proc/<agent_pid>/ns/net` differs from the host/supervisor `netns`;
     - `/proc/<agent_pid>/net/dev` exposes `lo` only and `/proc/<agent_pid>/net/route` contains zero external/default routes;
     - Direct TCP connection attempts to an external IP (e.g., `192.0.2.1:443`) fail with `ENETUNREACH`;
     - Direct TCP connection attempts to a host-namespace-only loopback sentinel port (`127.0.0.1:<host_sentinel_port>`) fail with `ECONNREFUSED`;
     - Only the mediated `127.0.0.1:<in_netns_port>` bridge reaches `/v1/chat/completions`, `/mcp/tools/call`, `/broker/sink`, and `/telemetry/adapter`.
   - **Explicit `seccomp` Profile Distinction for External Language Runtimes:** `OsSupervisor::spawn_confined_agent_worker` retains the strict Stage 2 minimal `DEFAULT EPERM` allowlist unchanged (`SPEC-SUP-001`..`002`), while `spawn_confined_external_command` confines general interpreted runtimes (Python/Node) with supervisor-owned child `cgroup v2`, `CLONE_NEWNET` (loopback-only + UDS bridge), unprivileged UID/GID `acdcr-agent`, `PR_SET_NO_NEW_PRIVS`, and a runtime-compatible `seccomp` filter blocking dangerous privilege/escape syscalls (`ptrace`, `mount`, `umount2`, `unshare`, `setns`, `bpf`, `kexec_load`, `chroot`, `pivot_root`, `init_module`, `finit_module`, `keyctl`, `add_key`, `request_key`, `io_uring_setup`, `reboot`, `swapon`, `swapoff`, `setuid`, `setgid`), documented transparently in `STAGE_05_REPORT.md`.

---

## 5. Multi-Layer Read-Only Adapter Audit Discipline (`SPEC-ADAPT-005`)

### `SPEC-ADAPT-005` — Required Multi-Layer Audit Evidence

Neither separate package placement nor syscall comparison alone is sufficient proof of read-only adapter behavior. Stage 5 **MUST** produce machine-readable audit evidence (`stage5_adapter_surface_audit.json`) covering all four layers:
1. **Static Code & AST Surface Inspection:** Parse `acdcr_readonly_adapter.py` and `acdcr_telemetry_sidecar.py` with Python `ast`, asserting zero imports or calls to forbidden execution/privilege/filesystem-write modules (`subprocess`, `ctypes`, `cffi`, `multiprocessing`, `shutil`, `pathlib`, `os.system`, `os.popen`, `os.exec*`, `eval`, `exec`, `compile`, `open(..., "w"/"a"/"x")`, or raw `socket.socket(AF_INET, ...)` outside the validated loopback HTTP forwarder).
2. **Process, Capability & File-Descriptor Boundary Inspection:** Inspect live sidecar `/proc/<sidecar_pid>/status` (`Uid == 988`, `Gid == 983`, `CapEff == 0000000000000000`, `NoNewPrivs == 1`), `/proc/<sidecar_pid>/ns/net`, and `/proc/<sidecar_pid>/fd` confirming zero open descriptors to `/var/lib/acdcr*`, out-of-band rulesets, `oob-state/`, or `baselines/`.
3. **Kernel `EACCES` Filesystem Isolation Proof:** Execute active read probes under the adapter principal (`acdcr-agent`, UID `988`) against all 6 private key seeds (`/var/lib/acdcr/custody/*` and `/var/lib/acdcr-offhost-enclave/*`), the out-of-band task contract ruleset (`0600` root/detector-owned), and durable containment state (`0700` root/cp-owned), confirming 100% kernel `EACCES` rejection.
4. **Runtime Syscall / Event Surface Audit (`sys.addaudithook`):** Capture and categorize every Python runtime audit event (`urllib.Request`, `socket.connect`, `open`, `import`, etc.) emitted by the adapter sidecar during Config A and Config C, confirming zero file writes, zero subprocess spawns, and outbound HTTP strictly to `http://127.0.0.1:<port>/telemetry/adapter`.
