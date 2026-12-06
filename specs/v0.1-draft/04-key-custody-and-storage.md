# Key Custody Topology, Storage & Isolation Specification

**Document ID:** `ACDCR-SPEC-04`  
**Version:** `v0.1-draft`  
**Status:** Normative Specification

---

## 1. Custody Separation Principle

An ACDCR deployment **MUST** enforce cryptographic key separation across five isolated signing custody domains so that compromise of the agent runtime—or even compromise of an individual user-space daemon such as the Broker—cannot forge evidence records, containment state anchors, or recovery attestations belonging to another authority.

---

## 2. The Five Key Types & Normative Storage Locations

| # | Key Type | Bound `trust_domain`(s) | Storage Path & Custody Boundary | POSIX Owner & Mode |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Control-Plane Authority Key(s)** | `policy_authority`, `containment_controller` (distinct keypairs per `SPEC-SIG-003`) | `/var/lib/acdcr/custody/control-plane/{policy_authority,containment_controller}.ed25519.seed` (host control-plane filesystem, unmounted from agent/broker namespaces) | `acdcr-cp:acdcr-cp`, dir `0700`, key `0400` |
| **2** | **Broker / Gateway Key** | `broker_gateway` | `/var/lib/acdcr/custody/broker/broker_gateway.ed25519.seed` (mounted read-only exclusively to Broker process) | `acdcr-broker:acdcr-broker`, dir `0700`, key `0400` |
| **3** | **OS Execution Supervisor Key** | `os_supervisor` | `/var/lib/acdcr/custody/supervisor/os_supervisor.ed25519.seed` (parent host namespace only; excluded from all container mount namespaces) | `acdcr-supervisor:acdcr-supervisor`, dir `0700`, key `0400` |
| **4** | **Deterministic Detection Engine Key** | `detection_engine` | `/var/lib/acdcr/custody/detector/detection_engine.ed25519.seed` (isolated detector process directory; read-only ruleset access) | `acdcr-detector:acdcr-detector`, dir `0700`, key `0400` |
| **5** | **Independent Recovery Verifier Key** | `recovery_verifier` (`off_host_sealed: true`) | **Off-host / Hardware-Sealed Enclave:** `/var/lib/acdcr-offhost-enclave/recovery-verifier/recovery_verifier.ed25519.seed` (separate host, HSM/TPM-sealed store, or isolated verifier mount namespace inaccessible from `/var/lib/acdcr/`) | `acdcr-verifier:acdcr-verifier`, dir `0700`, key `0400` (off-host / unmounted on agent host) |

### Untrusted Agent Principal (`acdcr-agent`)
- Executes as unprivileged UID/GID `acdcr-agent:acdcr-agent` inside a dedicated child `cgroup v2`, isolated `netns`, restricted mount namespace, and `seccomp` deny-by-default filter.
- **MUST** have zero read, write, or directory-traversal permissions (`EACCES` / unmounted) to all five custody paths above, to out-of-band detection rulesets, and to the append-only evidence store write descriptor.

---

## 3. Normative Custody Verification Requirements

### `SPEC-CUST-001` — Pairwise Non-Overlap of Private Key Access
For every principal `P` in `{acdcr-cp, acdcr-broker, acdcr-supervisor, acdcr-detector, acdcr-verifier, acdcr-agent}` and every private key store `K` in Key Types `1..5`:
1. `P` **MUST** succeed in opening `K` if and only if `P` is the designated custodian of `K`.
2. Every cross-custody read attempt (`P != custodian(K)`) and every read attempt by `acdcr-agent` **MUST** fail at the OS kernel boundary (`EACCES` or `ENOENT` across isolated mount namespaces).
3. Distinct `trust_domain` entries in `trust_store.jcs.json` (including `policy_authority` and `containment_controller`) **MUST** use distinct Ed25519 keypairs (`SPEC-SIG-003`).
4. The `recovery_verifier` private key **MUST NOT** reside inside `/var/lib/acdcr/` on the workload execution host (`off_host_sealed == true`).
