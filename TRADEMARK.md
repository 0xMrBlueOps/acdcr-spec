# Trademark & Conformance Policy (`TRADEMARK.md`)

**Project:** ACDCR — Agent Compromise Detection, Containment & Recovery

---

## 1. Open Apache-2.0 Code, Protected Identity

All specifications, schemas, conformance suites, adapters, and single-node implementations are licensed under `Apache-2.0` (`LICENSE`) for frictionless audit, embedding, and deployment. Per Section 6 of `Apache-2.0`, copyright grants do not transfer trademark or certification rights. Protecting the **ACDCR** identity ensures that users can trust any software claiming ACDCR conformance.

---

## 2. Covered Marks

- **ACDCR**
- **Agent Compromise Detection, Containment & Recovery**
- **`acdcr-verify`** (identifying a conformant offline evidence-verification CLI)
- **"ACDCR Conformant"** / **"ACDCR Certified"** marks and project logos

> **Canonical Naming Rule:** Do not abbreviate or rename **ACDCR** or **`acdcr-verify`** to `ADCR` or `adcr-verify`.

---

## 3. Nominative & Research Use (Permitted Without Prior Approval)

1. Redistributing unmodified official `acdcr-spec` releases or unmodified `Apache-2.0` builds of `acdcr` and `acdcr-verify`.
2. Truthfully stating that an independent tool *"consumes ACDCR v0.1-draft bundles"* or *"implements a clean-room verifier targeting ACDCR v0.1-draft"*, while keeping project branding distinct.
3. Academic publications, threat-emulation benchmarks, and security advisories referencing **ACDCR**.

---

## 4. Requirements to Claim "ACDCR Conformant (vX.Y)"

An implementation or product may claim **"ACDCR Conformant (vX.Y)"** only when:
1. It passes 100% of the published positive and negative conformance corpus in `acdcr-spec/conformance/` for `vX.Y` without test skips or modifications.
2. Evidence bundles it produces verify cleanly offline (`exit 0`) under an unmodified build of `acdcr-verify`.
3. It preserves every normative `MUST` / `MUST NOT` rule for the claimed profile.
4. It publishes reproducible conformance test logs tied to the exact release digest.

---

## 5. Uses Requiring Written Permission

1. **Non-Conformant or Schema-Altering Forks:** Forks that modify normative schemas or fail any conformance vector **MUST** rebrand and rename binaries away from `ACDCR` and `acdcr-verify`.
2. **Primary Product / Company Branding:** Using `ACDCR` in company names, domain names, or commercial SaaS branding in ways implying official endorsement requires a written trademark license.
