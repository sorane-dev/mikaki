# Trust Framework: `ic-document-pa/v1` (ADR 0020 Stage 3)

> **Status (`CODE-PRIN-02`):** **Locally verified** in portable Rust unit and integration tests (`crates/identity/src/verified_claims.rs`, `crates/identity/tests/verified_claims.rs`, and `crates/identity/src/passport/tests.rs`). **Not wired to OP `/par` or `/userinfo`, not advertised in Discovery, and not deployed in production.**

- **Identifier:** `https://mikaki.org/trust-framework/ic-document-pa/v1`
- **Profile standard:** [OpenID Connect for Identity Assurance 1.0](https://openid.net/specs/openid-connect-4-identity-assurance-1_0.html) (UserInfo only; never in ID Tokens)
- **Governing decision:** [ADR 0020](adr/0020-verified-identity-idp-profile.md)

## Assurance scope and explicit limits

This trust framework represents **cryptographic Passive Authentication / static issuer-signed IC document verification linked by an authenticated Mikaki account owner**:

- **What it proves:** The projected attributes match issuer-signed data verified against pinned trust anchors (and, for passports, current CSCA/CRL checks) as of `verification.time`, bounded by `evidence_valid_until`.
- **What it does NOT prove:**
  - `live_possession_verified: false` — no proof that the physical chip was present at UserInfo release time.
  - `face_matching_verified: false` — no biometric or portrait comparison is performed.
  - `government_ekyc: false` — not a government-certified eKYC, JPKI, or official PID/mDL credential service.

## V1 claim availability matrix

| Claim | Passport (`DG1` only) | Passport (`DG1` + `DG11`) | My Number Card (input-support AP) | Driving License (IC) | Notes |
| --- | --- | --- | --- | --- | --- |
| `name` | Available (`name_mrz`) | Available (prefers `full_name_dg11`) | Available | Available | Strictly separate from self-asserted Owner Vault `name`. |
| `address` | Unavailable | Unavailable | Available (`{"formatted": ...}`) | Available (`{"formatted": ...}`) | Always projected as OID4IDA `{"formatted": "..."}`. |
| `birthdate` | Unavailable | Available (`YYYY-MM-DD`) | Available (`YYYY-MM-DD`) | Available (`YYYY-MM-DD`) | Never inferred from 2-digit `birth_date_mrz`. |
| `age_over_18` | Unavailable | Available (boolean) | Available (boolean) | Available (boolean) | Calendar age derived strictly from verified 4-digit `birthdate`. |
| `age_over_20` | Unavailable | Available (boolean) | Available (boolean) | Available (boolean) | Calendar age derived strictly from verified 4-digit `birthdate`. |
| `gender` | Available (`M`/`F` only) | Available (`M`/`F` only) | Available | Available | Passport `<` (unspecified) fails closed as unavailable. |
| `nationality` | Available (3-letter ISO) | Available (3-letter ISO) | Unavailable | Unavailable | Uppercase 3-letter ASCII code from signed `DG1`. |
| `document_expiry_date` | Unavailable | Unavailable | Available (`YYYY-MM-DD`) | Available (`YYYY-MM-DD`) | Never inferred from 2-digit `expiry_date_mrz`. |

Requesting any unavailable claim fails closed with `Error::ClaimUnavailable` without returning partial claims.

## Consent isolation and self-asserted separation

- Per-claim consent is mandatory for every requested claim. Consent to `birthdate` **never** authorizes `age_over_18` or `age_over_20`, and consent to `age_over_18` or `age_over_20` **never** authorizes `birthdate` or the other threshold.
- Boolean `value` constraints are permitted only on `age_over_18` and `age_over_20` to prevent equality-oracle probes on `name`, `address`, or `birthdate`.
- Self-asserted Owner Vault `name` (served as top-level `name` via `userinfo-claim-worker`) is never mixed into or promoted as `verified_claims.claims.name`.

## Excluded sensitive fields

The normalized source (`VerifiedIdentitySource`) and projected `verified_claims` output never include document numbers, personal numbers, `DF31`, raw EF bytes, raw MRZ strings, portraits, registered domicile, telephone numbers, or raw card signatures.

## Discovery and production activation gate

Per [ADR 0020](adr/0020-verified-identity-idp-profile.md), Discovery must **not** advertise `verified_claims` or `claims_parameter_supported: true` until:

1. Authenticated PAR (`/par`) and UserInfo (`/userinfo`) wire integration enforces atomic consent, linkage erasure, and key/CRL/expiry checks (`CODE-WEB-03`).
2. Full negative-control tests pass (wrong issuer/RP, stale policy, expired/revoked key or CRL, missing/withdrawn consent, cross-document fallback).
3. Interoperability is demonstrated against a named Web RP.
