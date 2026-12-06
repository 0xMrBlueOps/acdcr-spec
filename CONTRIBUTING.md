# Contributing & DCO Policy (`CONTRIBUTING.md`)

**Project:** ACDCR — Agent Compromise Detection, Containment & Recovery

---

## 1. Developer Certificate of Origin (DCO 1.1) Mandate

Every commit contributed to `acdcr-spec` or `acdcr` **MUST** include a `Signed-off-by:` trailer certifying compliance with the **Developer Certificate of Origin, Version 1.1** (`https://developercertificate.org/`):

```text
Signed-off-by: Your Real Name <your.email@example.com>
```

Use `git commit -s` to add this trailer automatically. By signing off, you certify that you authored the contribution or otherwise hold the legal right to submit it under this repository's `Apache-2.0` license (`LICENSE`), and that the contribution record (including your sign-off) is public and permanent. Pull requests missing a valid DCO sign-off on any commit are blocked from merging.

---

## 2. Spec-First Contribution Discipline

1. **Specification Leads Implementation:** Changes to evidence formats, canonicalization rules, cryptographic verification, state transitions, or exit codes **MUST** be proposed and merged in `acdcr-spec` before landing in any implementation repository.
2. **Vector Co-Commitment:** Any change adding or modifying a normative `MUST` or `MUST NOT` rule **MUST** include at least one positive and/or negative conformance vector in `conformance/` and update `traceability_matrix.json` in the same pull request.
3. **Negative Corpus Coverage:** When adding parser or schema rules, include adversarial inputs targeting boundary values, malformed encodings, duplicate keys, unnormalized Unicode, and signature/chain tampering.
