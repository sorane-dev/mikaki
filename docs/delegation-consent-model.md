# Bounded delegation consent model and standards mapping (Issue #352)

> **Status (`CODE-PRIN-02`):** **Locally verified** in portable Rust unit tests and isolated in-process Reference OP/RS end-to-end tests (`crates/auth/src/delegation.rs`, `crates/oidc/src/delegation_bridge.rs`, and `crates/oidc/tests/bounded_delegation_reference_e2e.rs`). **Not deployed in production.** No production `/token` token-exchange endpoint, production D1 consent ledger, or external third-party interoperability is claimed.

This document defines the separated, versioned, machine-readable model for bounded AI delegation under [ADR 0019](adr/0019-bounded-delegation-core.md) and maps it to RFC 9396, ISO/IEC TS 27560, W3C DPV, and OpenID Grant Management.

## Separated records and authorities

Mikaki never collapses a human consent decision, a live OAuth grant, a bearer/sender-constrained access token, and an enforcement audit event into a single mutable row:

| Layer | Type | Mutability | Purpose | Excluded data |
| --- | --- | --- | --- | --- |
| 1. Request | `RarAuthorizationDetail` (`crates/oidc/src/token_exchange.rs`) / `AuthorizationDetail` (`crates/auth/src/delegation.rs`) | Transient input | Client/agent request expressed as RFC 9396 `authorization_details`. | Free-form prose, unknown fields, credentials. |
| 2. Presentation | `ConsentPresentation` | Embedded in consent | Binds the decision to the exact UI prompt (`presentation_digest`, `locale`, `displayed_at`). | Rendered HTML or personal snapshot contents. |
| 3. Human decision | `ConsentRecord` (`schema_version: 1`) | **Immutable** | Records owner, `owner_epoch`, `policy_revision`, client, workload, requested vs. approved RAR, expiry, and SHA-256 `digest`. Revoking a grant never rewrites it. | Bearer tokens, DPoP keys, snapshot plaintext, unnecessary PII. |
| 4. Authoritative grant | `DelegationGrant` | Mutable (`revision`, `revoked`) | Live OAuth authorization derived from a verified `ConsentRecord`. Checked atomically on every token exchange and RS enforcement call. | Bearer tokens, DPoP private keys, snapshot plaintext. |
| 5. Narrowed token | `IssuedDelegatedToken` / RFC 9068 `at+jwt` + RFC 9449 DPoP | Short-lived wire credential (max 3600s) | Carries `sub`, `act.sub`, `cnf.jkt`, narrowed `authorization_details`, `mikaki_grant_id`, `mikaki_grant_revision`, and `mikaki_consent_digest`. | Raw consent UI text, private keys, plaintext payload. |
| 6. Execution audit | `DelegatedEnforcementAudit` | Append-only event | Records `consent_id`, `consent_digest`, `grant_id`, `grant_revision`, `token_jti`, `dpop_jti_hash`, principal IDs, resource/action/identifier/datatype, timestamp, and decision. | Raw DPoP `jti`, access tokens, `subject_token`, `actor_token`, plaintext payloads. |

## Layered dependency boundary

Per `AGENTS.md`, portable protocol and policy code follows `Worker -> OIDC -> auth -> WebAuthn`:

- `mikaki_auth::delegation` holds resource-agnostic domain rules (consent recording/integrity, grant narrowing, revocation, and AuthZEN-shaped `EnforcementGuard`).
- `mikaki_oidc::token_exchange` and `mikaki_oidc::delegation_bridge` hold wire parsing/verification (RFC 8693 form, RFC 9396 RAR, RFC 9068 `at+jwt`, RFC 9449 DPoP) and the typed bridge (`evaluate_verified_delegated_request` returning `VerifiedDelegatedEnforcement`).
- Neither crate performs HTTP I/O, D1 queries, wall-clock lookups, or randomness generation. Persistence adapters (future Worker integration) must repeat owner, epoch, policy revision, revocation, and DPoP replay checks atomically in storage (`CODE-WEB-03`).

## RFC 9396 profile and narrowing semantics

- Profile type URI: `https://mikaki.org/rar/bounded-delegation/v1`.
- Both domain (`AuthorizationDetail`) and wire (`RarAuthorizationDetail`) types use `#[serde(deny_unknown_fields)]` and reject unknown `type` values, duplicate entries, invalid tokens, and non-canonical HTTPS URIs containing queries, fragments, userinfo, or whitespace.
- Strict subset narrowing applies at every boundary:
  1. `approved_details` must be covered by `requested_details`.
  2. `DelegationGrant` inherits `approved_details` bound to `consent_digest`.
  3. Token exchange (`exchange_token`) requires requested details to be covered by the grant's `approved_details` and bounds `exp` by `min(grant.expires_at, actor.expires_at, consent.expires_at)` and `MAX_TOKEN_SECONDS` (3600s).
  4. Runtime RS enforcement checks **both** the token's narrowed `authorization_details` (`TokenScopeDenied` if an action allowed by the grant was narrowed out of the token) and the live grant's AuthZEN-shaped evaluation.
- A grant is authoritative runtime state, not the consent record itself. Revoking a grant transitions `revision` (`1 -> 2`) and sets `revoked = true`; the original `ConsentRecord` stays intact and retains its identical `digest`.

## ISO/IEC TS 27560 and W3C DPV mapping

Mikaki aligns conceptually with [ISO/IEC TS 27560](https://www.iso.org/standard/80392.html) and the [W3C DPV Guide for 27560 Consent Records and Receipts](https://www.w3.org/community/reports/dpvcg/CG-FINAL-guide-27560-20240801/), without claiming formal legal or standards conformance:

| Concept (TS 27560 / DPV) | Mikaki field / construct | Notes |
| --- | --- | --- |
| `schemaVersion` | `ConsentRecord.schema_version` (`1`) | Versioned integrity-hashed record. |
| `recordIdentifier` | `ConsentRecord.id` | Unique opaque identifier. |
| `piiPrincipalId` / subject | `ConsentRecord.owner` + `owner_epoch` | Opaque account ID only; no legal name, email, or address stored. |
| `piiController` / recipient | `client_id` + `workload_id` | Identifies the RP client and acting workload separately. |
| `consentStatus` | Separate `DelegationGrant.revoked` / `revision` | Current live authority is intentionally separated from immutable consent history. |
| `notice` / presentation | `ConsentPresentation` (`presentation_digest`, `locale`, `displayed_at`) | Links the decision to the exact rendered prompt without storing personal content. |
| `processing` / purpose & data | `authorization_details` (`locations`, `actions`, `datatypes`, `identifier`) | Strict RFC 9396 machine-readable permissions. |
| `expiration` / validity | `recorded_at`, `expires_at` (capped at `MAX_GRANT_SECONDS = 86_400`) | Bounded lifetime; never indefinite. |
| Receipt / integrity | `ConsentRecord.digest` (SHA-256 domain-separated hash) | Any tampering fails `restore_authority_record` with `ReviewMismatch`. |

Intentionally omitted fields include legal jurisdiction assertions, free-form personal identifiers, email addresses, and raw receipt payloads containing plaintext. Standards or regulatory compliance must not be claimed without separate qualified review.

## OpenID Grant Management (Implementer's Draft 03) assessment

[Grant Management for OAuth 2.0](https://openid.net/specs/oauth-v2-grant-management-03.html) remains an Implementer's Draft with limited ecosystem interoperability across general-purpose AI/agent clients.

- **Adopted internally:** explicit `grant_id`, monotonic `grant_revision`, immutable consent reference (`consent_digest`), explicit revocation separated from token expiry, and strict narrowing semantics.
- **Deferred:** exposing the HTTP Grant Management endpoint (`/grants/{grant_id}` and `grant_management_action` authorization parameter) until a named external RP or agent client requires wire-level Grant Management interoperability.

## Revocation and post-disclosure limits

The isolated Reference RP/RS end-to-end test (`crates/oidc/tests/bounded_delegation_reference_e2e.rs`) verifies:

- After grant revocation (`rev 1 -> 2`), any **subsequent** token exchange fails closed with `Denied::Revoked`.
- After grant revocation, any **subsequent** RS request carrying a still-unexpired `at+jwt` and fresh valid DPoP proof fails closed with `Denied::Revoked` when live authority is checked.
- Concurrent revocation between initial verification and final `EnforcementGuard::confirm` fails closed with `Denied::StaleAuthority` without disclosing snapshot bytes.
- **Disclosure limit:** revocation prevents *new* access; it **cannot recall plaintext copies already disclosed** to an agent or downstream system before revocation, nor guarantee halting work already executing inside an external service outside Mikaki's authority boundary.
