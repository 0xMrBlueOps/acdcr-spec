# RFC-0005: Honest Key Custody Assurance Tiers, Complete 6-Instance Inventory, Multi-Epoch Key Rotation, Rollback-Resistant Registry, and Terminal Revocation

- **RFC ID:** `RFC-0005`
- **Amends:** `ACDCR-SPEC-04` (`specs/v0.1-draft/04-key-custody-and-storage.md`, `v0.1-draft` -> `v0.1-draft+a1`)
- **Stage 1, Stage 2 & Stage 3 Freeze Compatibility:** Zero changes to `ACDCR-SPEC-01..03`, `ACDCR-SPEC-05`, `ACDCR-SPEC-06`, `RFC-0001..0004`, `acdcr-jcs`, `acdcr-evidence`, `acdcr-verify`, or `acdcr-cleanroom-verifier-py`. Preserves full wire compatibility with `trust_store.jcs.json` (`SPEC-SIG-003`) while eliminating inflated off-host/hardware assurance claims and enforcing key rotation and irreversible revocation.
- **Status:** `ACCEPTED`

---

## 1. Motivation & Adversarial Gap Summary

Adversarial review of `ACDCR-SPEC-04` (`v0.1-draft`), `custody_split_proof.json`, and workspace key-loading / verification paths identified six gaps (`Gap K1`–`Gap K6`):

1. **Conflated `off_host_sealed` / Mount-Namespace Claim (`Gap K1`):** `ACDCR-SPEC-04` (`v0.1-draft` §2 Row 5) grouped an *"isolated verifier mount namespace inaccessible from `/var/lib/acdcr/`"* under *"Off-host / Hardware-Sealed Enclave"*. A Linux mount namespace or separate directory on the same kernel (`/var/lib/acdcr-offhost-enclave/`) provides **local POSIX UID/filesystem isolation**, *not* off-host or hardware-backed TPM/HSM protection against root or kernel compromise.
2. **Unhardened Key Loading in 5 of 6 Domains (`Gap K2`):** Five key instances (`policy_authority`, `containment_controller`, `broker_gateway`, `os_supervisor`, `detection_engine`) relied on `DomainSigner::from_custody_file` (`fs::read`), lacking `lstat` + `O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`, parent-directory `0700` checks, seed `0400`/`0600` permission checks, domain directory confinement, and load-time weak/Torsion-8 point rejection.
3. **Key Instances vs. Custody Domains (`30` vs. `36` Checks, `Gap K3`):** `KEY-TYPE-1-CONTROL-PLANE` contains **two** distinct Ed25519 key instances (`policy_authority` and `containment_controller`), yielding **6 cryptographic key instances across 6 trust domains and 5 OS custodian principals (+ untrusted `acdcr-agent`)**. Prior proofs checked 5 files (`30` checks instead of `6 x 6 = 36`) and lacked a 12-attribute per-key-instance lifecycle inventory.
4. **Single-Key Pinning Breaking Key Rotation (`Gap K4`):** Runtime components pinned a single `(key_id, VerifyingKey)`, causing `ContainmentController` durable ledger reconstruction to fail closed (`integrity_compromised = true`) whenever `containment_controller` rotated to a new key in a subsequent epoch.
5. **Missing Rollback-Resistant Lifecycle Registry, Validity Windows & Terminal Revocation (`Gap K5`):** Runtime signers and verifiers lacked an authenticated, rollback-resistant `custody_registry.jcs.json` enforcing monotonic `registry_seq`, epoch/timestamp validity windows, and irreversible terminal `"REVOKED"` status.
6. **Late Cross-Domain / Cross-Generation Seed Reuse Detection (`Gap K6`):** Reusing an identical 32-byte Ed25519 seed across two domains or across rotated key generations was not blocked at key-loading and registry-enrollment time.

---

## 2. Summary of Normative Amendments (`ACDCR-SPEC-04 v0.1-draft+a1`)

1. **`SPEC-CUST-001` (`v0.1-draft+a1` — `6 x 6 = 36` Pairwise Custody Non-Overlap & Universal Seed-Loader Hygiene):**
   Expands pairwise kernel access verification across all **6 key instances x 6 OS principals (`36` checks)** and mandates `lstat` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat(S_ISREG)`, `(dir_mode & 0o077) == 0`, `(file_mode & 0o077) == 0`, exact 32-byte bounded reads, `!vk.is_weak()`, domain directory confinement, and load-time uniqueness of `(key_id, public_key_hex)` across **all 6 trust domains** and rotated key generations.
2. **`SPEC-CUST-002` (Honest `CustodyAssuranceTier` Taxonomy & Frozen Wire `off_host_sealed` Scoping):**
   Defines machine-checked tiers `"LOCAL_POSIX_UID_ISOLATED"` (`hardware_backed: false`, `genuinely_off_host: false`), `"REMOTE_OFF_HOST_SIGNER"`, and `"HARDWARE_TPM_HSM_SEALED"`. Local filesystem `.ed25519.seed` files (including those in `/var/lib/acdcr-offhost-enclave/` or mount namespaces on the same host) **MUST** be classified `"LOCAL_POSIX_UID_ISOLATED"`; claiming hardware or remote off-host tiers on a local `.seed` file **MUST** fail closed. Scopes the frozen `SPEC-SIG-003` wire boolean `"off_host_sealed": true` in `trust_store.jcs.json` strictly to logical separation outside `/var/lib/acdcr/`.
3. **`SPEC-CUST-003` (Complete 12-Attribute Key Inventory & Monotonic Rollback-Resistant `custody_registry.jcs.json`):**
   Defines `custody_registry.jcs.json` signed by an offline/out-of-band `custody_authority` Ed25519 key (`"ACDCR-CUSTODY-REGISTRY-V1\x00"`) with a strictly monotonic `"registry_seq"` (`>= 1`) and durable high-water-mark tracking—rejecting any registry reload or update whose `registry_seq` regresses relative to the last verified sequence.
4. **`SPEC-CUST-004` (Epoch & Timestamp Validity-Window Bound Signing and Rotation):**
   Permits signing and new-artifact authorization exclusively with `"ACTIVE"` keys inside `[valid_from_epoch, valid_until_epoch]` and `[not_before_unix_ms, expires_at_unix_ms)`, with at most one `"ACTIVE"` key per `trust_domain` at any epoch.
5. **`SPEC-CUST-005` (Historical Verification Preservation Across Key Rotation):**
   Preserves seamless offline verification (`Exit 0` in unmodified `acdcr-verify` and `acdcr_verify_cleanroom.py`) of historical pre-rotation and post-rotation bundles via multi-key `trust_store.jcs.json` (`ACTIVE` + `RETIRED`), and enables `ContainmentController` to reconstruct multi-epoch durable ledgers across rotated `"RETIRED"` keys within their historical epoch windows while rejecting `"RETIRED"` keys for new signing.
6. **`SPEC-CUST-006` (Irreversible Terminal `"REVOKED"` State & Compromise Response):**
   Mandates that `"REVOKED"` is a **terminal state**: once any `key_id` or `public_key_hex` is marked `"REVOKED"`, it **MUST NOT** transition back to `"ACTIVE"` or `"RETIRED"` or re-enroll under a new `key_id`. Revoked keys are immediately barred from signing, lease issuance, spawn-grant verification, containment transitions, recovery authorization, and post-revocation operational `trust_store.jcs.json` exports (`Exit 13` on post-revocation forged bundles).
