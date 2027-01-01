# `sorane-dev/send` HTTPS JSON Intake Contract (`link_only`, v1)

This document defines the versioned HTTPS JSON intake contract between an external NFC client (`sorane-dev/send` on Android/iOS) and Mikaki's identity intake endpoints under [ADR 0020](adr/0020-verified-identity-idp-profile.md).

> **Status note (`CODE-PRIN-02`):**
> - **Implemented and locally/CI-verified on `main`:** Passport `DG1` + optional `DG11` verification (`#412`), `link_only` intake endpoints for Passport and IC cards, atomic Passport `link_only` approval into `identity_document` + `/identity` (`nationality` included) + `/identity/release` + default-disabled OID4IDA 1.0 `verified_claims` UserInfo (`#416`, `#418`, `#420`), and optional validated `IDENTITY_LINK_COMPLETION_URL` return links on `link_only` completion pages.
> - **Not yet implemented / not yet deployed:** `sorane-dev/send` client-side HTTPS intake integration, physical-card qualification for My Number Card and Driving License (`#117`), named Web RP interoperability testing, Discovery advertisement (`claims_parameter_supported` remains `false`), and production deployment of post-`#198` `main` commits.

## Coupling and Trust Boundaries

- **Zero cross-repository Cargo dependency:** `sorane-dev/send` keeps its own Android/iOS NFC transports and `send-crypto-ffi` PACE/BAC reader. Mikaki's [`crates/identity`](../crates/identity) remains the authoritative server-side cryptographic verifier.
- **Two-stage browser approval boundary:**
  1. The native client POSTs raw issuer-signed evidence bytes with `"mode": "link_only"` (omitting `holder_jwk` and polling).
  2. Mikaki verifies the signature chain, revocation status, and internal consistency, creates a short-lived pending transaction, and returns `approval_url`.
  3. The client opens `approval_url` in the system browser (`Custom Tabs` on Android, `ASWebAuthenticationSession` on iOS). The account owner reviews the verified attributes and approves linkage under a live Mikaki Passkey SSO session.
- **No OIDC token escalation:** Ordinary OIDC access tokens never acquire `/identity` intake or linkage authority.
- **Domain separation:** The client's App Link / Universal Link host (for example, `send.sorane.dev`) must remain strictly distinct from the Mikaki issuer host (for example, `app.mikaki.org`) per [ADR 0018](adr/0018-idp-focused-slimming.md) and [ADR 0020](adr/0020-verified-identity-idp-profile.md).

## Endpoints and Wire Schemas (`mode: "link_only"`)

All intake requests require `Content-Type: application/json`, are rate-limited via `IDENTITY_RATE_LIMIT`, and return `Cache-Control: no-store` and `Pragma: no-cache`.

### 1. Japanese Passport (ICAO 9303 TD3) — `POST /identity/passport/intake`

- **Feature flags:** `IDENTITY_ENABLED=true` and `IDENTITY_PASSPORT_ENABLED=true` (does **not** require `IDENTITY_TRUSTED_KEYS`).
- **Request body cap:** 32 KiB.
- **Prohibited data groups:** `sorane-dev/send` must extract only `DG1`, `SOD`, and optional `DG11`. **`DG2` portraits must never be transmitted to Mikaki.**
- **Date handling:** Never infer a 4-digit century from 2-digit MRZ `birth_date_mrz` or `expiry_date_mrz`. When `dg11` is absent (`6A82`), Mikaki falls back to the DG1-only subset (`[1]`: `name`, `nationality`, `gender`) and refuses `birthdate`, `age_over_18`, and `age_over_20`.

**Request (canonical unpadded base64url strings, `deny_unknown_fields`):**

```json
{
  "evidence": {
    "dg1": "<93-byte EF.DG1, base64url>",
    "sod": "<EF.SOD, <= 8192 bytes, base64url>",
    "dg11": "<optional EF.DG11, <= 4096 bytes, base64url>"
  },
  "mode": "link_only"
}
```

- `holder_jwk` must be omitted in `link_only` mode (mixing `mode: "link_only"` with `holder_jwk` returns `400 invalid_request`).

**Response (`200 OK`):**

```json
{
  "transaction_id": "<43-char base64url ID>",
  "mode": "link_only",
  "approval_url": "https://app.mikaki.org/identity/passport/approve?tx=<transaction_id>",
  "expires_in": 600,
  "checked_data_groups": [1, 11]
}
```

- `expires_in` is clamped to `min(600, evidence_valid_until - now)`.
- `checked_data_groups` is `[1]` for DG1-only evidence or `[1, 11]` when `dg11` passes SOD hash verification and DG1 consistency checks.
- **No polling:** Calling `POST /identity/passport/poll` on a `link_only` transaction returns `404 transaction_unavailable`.
- **Policy isolation:** Upon approval, Mikaki stores the linked passport in `identity_document` under domain-separated `policy_hash = SHA-256("passport:" || policy.fingerprint())` so it never leaks into card Wallet issuance, legacy `mikaki_linked_document`, or legacy `IDENTITY_AGE_REQUESTS_ENABLED`.

### 2. My Number Card (Input-Support AP) — `POST /identity/intake`

- **Feature flags:** `IDENTITY_ENABLED=true`, `IDENTITY_ISSUANCE_ENABLED` not `"false"`, and valid `IDENTITY_TRUSTED_KEYS`. Physical-card key/EF qualification remains gated under `#117`.
- **Request body cap:** 48 KiB.
- **Strict EF rules:** Read `EF0002` (`attributes`) and `EF0003` (`signature`) only. **`EF0001` (individual number) must never be read.** `EF0003` contains `DF31` (personal-number hash) in its signed preimage; Mikaki verifies the signature transiently, zeroizes the evidence in memory, and never persists `EF0003` or `DF31` in D1, R2, or logs.

**Request (`deny_unknown_fields`):**

```json
{
  "evidence": {
    "document_type": "my_number_card",
    "attributes": [/* EF0002 bytes */],
    "signature": [/* EF0003 bytes */]
  },
  "mode": "link_only"
}
```

### 3. Japanese Driving License (IC Card, NPA §4) — `POST /identity/intake`

- **Feature flags:** Same as My Number Card above; physical-card qualification remains gated under `#117`.
- **Request body cap:** 48 KiB.
- **Fixed-size EFs:** Read `DF1/EF01` (`attributes`, 880 bytes), `DF1/EF02` (`domicile`, 82 bytes), `DF2/EF01` (`photo`, 2005 bytes, PIN2), and `EF07` (`signature`, 578 bytes).
- **Retention rules:** PINs stay on-device and are zeroized immediately. Registered domicile, photo, and licence numbers are never retained in Mikaki after signature verification.

**Request (`deny_unknown_fields`):**

```json
{
  "evidence": {
    "document_type": "driving_license",
    "attributes": [/* 880 bytes */],
    "domicile": [/* 82 bytes */],
    "photo": [/* 2005 bytes */],
    "signature": [/* 578 bytes */]
  },
  "mode": "link_only"
}
```

**Response for both card types (`200 OK`):**

```json
{
  "transaction_id": "<43-char base64url ID>",
  "mode": "link_only",
  "approval_url": "https://app.mikaki.org/identity/approve?tx=<transaction_id>",
  "expires_in": 600
}
```

- `holder_jwk`, `holder_jwks`, and `credential_configuration_id` must all be omitted in `link_only` mode.
- Calling `POST /identity/poll` on a `link_only` transaction returns `404 transaction_unavailable`.

## Browser Approval and Completion Return

- Open `approval_url` in the platform system browser (`Custom Tabs` / `ASWebAuthenticationSession`), never inside an embedded WebView.
- Approval pages enforce `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, and strict CSP.
- **Optional return link (`IDENTITY_LINK_COMPLETION_URL`):** Operators may configure a single allowlisted App Link / Universal Link URL (for example, `https://send.sorane.dev/identity/complete`). Before committing a `link_only` approval, Mikaki validates the configured URL via `validate_link_completion_url`:
  - `https://` scheme only, length `<= 256`, no whitespace/control characters, canonical serialized form.
  - No userinfo, no explicit port, no query string, and no fragment (prevents secrets or identity attributes in return URLs).
  - Non-root path without `//`.
  - Public-style DNS domain (no IP literals, no `localhost`, `.localhost`, `.local`, or `.internal`).
  - Host must be strictly different from the Mikaki issuer host.
- If `IDENTITY_LINK_COMPLETION_URL` is configured but invalid, `link_only` approval fails closed with `503 issuer_unavailable` **before** mutating D1.
- If unset, the completion page keeps its direct link to `/identity` without an external return link.
- Note on HTTP status codes:
  - Passport `POST /identity/passport/approve` returns `200 OK` HTML with `rel="noopener noreferrer"` on the optional return link.
  - Card `POST /identity/approve` (`decision=link`) returns `200 OK` HTML with the same headers and return link.

## Error Responses

| Status | Error code | Meaning |
| --- | --- | --- |
| `400` | `invalid_request` | Malformed JSON, unknown fields, non-canonical base64url, oversized body, unknown `mode`, or `holder_jwk`/batch parameters mixed with `link_only`. |
| `404` | `not_found` | Feature disabled (`IDENTITY_ENABLED` or `IDENTITY_PASSPORT_ENABLED` not `"true"`). |
| `422` | `passport_verification_failed` / `document_verification_failed` | Signature, CSCA/issuer chain, CRL freshness, SOD hash, or DG1/DG11 consistency verification failed. |
| `429` | `slow_down` | Rate limit reached or pending-transaction cap reached. |
| `503` | `issuer_unavailable` | Signing key, trust policy, or configured `IDENTITY_LINK_COMPLETION_URL` is unavailable or invalid. |

## Client Zero-PII Rules (`sorane-dev/send`)

- Never log raw `dg1`, `sod`, `dg11`, card EF bytes, PINs, `transaction_id`, or `approval_url`.
- Never persist raw evidence bytes or PINs beyond the transient NFC read + HTTPS POST lifecycle; zeroize buffers immediately after upload or error.
- Never request or transmit `DG2` portraits or My Number Card `EF0001`.
- Treat the completion URL purely as a navigation cue with zero state, secrets, or identity attributes; inspect linkage state only inside an authenticated browser session at `/identity`.
