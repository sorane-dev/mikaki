# Verified-Identity-First IdP profile: sorane-send NFC intake and Web RP verified_claims

**Status:** Accepted, 2026-12-31. Extends [ADR 0018](0018-idp-focused-slimming.md) and [ADR 0019](0019-bounded-delegation-core.md); defines the near-term delivery order and Web RP verified-identity profile while preserving existing assurance-honesty and claim-vs-evidence boundaries.

> **Status note (`CODE-PRIN-02`):** This ADR records an accepted architecture and sequencing decision. It does not claim that Passport `DG11` verification, `link_only` intake, `sorane-dev/send` integration, or the `verified_claims` Web RP UserInfo profile are implemented, physically qualified, or deployed. See [status](../status.md) for current verified and deployed evidence.

## Context

[ADR 0018](0018-idp-focused-slimming.md) and [ADR 0019](0019-bounded-delegation-core.md) focused Mikaki on four cohesive Identity Provider pillars:

1. **Passkey / OIDC OP core:** Portable Rust WebAuthn verification, OIDC Core / FAPI 2.0 readiness (PAR, DPoP, PKCE S256, `private_key_jwt`), DBSC, Access integration, and Queue-backed Back-Channel Logout.
2. **Verified-identity and OID4VCI / HAIP credential issuance:** [`crates/identity`](../../crates/identity), OP-side issuance endpoints, Japanese passport CSCA/CRL verification, and `services/android-attestation-verifier`.
3. **Zero-Knowledge UserInfo selective disclosure:** [`crates/userinfo-claim-worker`](../../crates/userinfo-claim-worker) and encrypted `personal/name` custody kept separate from the OP database so the OP does not accumulate self-asserted profile plaintext.
4. **Standard-protocol bounded delegation:** Portable Owner/Workload/Run, RAR, Token Exchange, DPoP narrowing, AuthZEN-shaped policy evaluation, and human consent (`#352`) rules extracted into [`crates/auth/src/delegation.rs`](../../crates/auth/src/delegation.rs) (PR `#403`), paired with RFC 8693 token exchange, `at+jwt`, and DPoP RS verification in [`crates/oidc/src/token_exchange.rs`](../../crates/oidc/src/token_exchange.rs) (PR `#404`).

Maintaining equal velocity on all four pillars at once risks delaying practical adoption of Mikaki as a production IdP. In particular:

- **Base IdP production readiness (Axis A)** is the prerequisite before any higher-layer identity or delegation feature can protect real accounts and relying parties (RPs).
- **Bounded delegation (Axis B / Pillar 4)** already has clean portable cores in `crates/auth/src/delegation.rs` and `crates/oidc/src/token_exchange.rs`, but defining wire endpoints without a concrete target AI agent and resource server risks speculative design. Keeping those cores intact until a concrete use case emerges avoids wasted churn.
- **Verified-Identity-First IdP (Axis A + Axis C)** can be delivered in the near term by combining Pillars 1–3: using `sorane-dev/send` (Android/iOS) as the external NFC document reader and exposing standard Web RP `verified_claims` over OIDC UserInfo. Inspection of `sorane-dev/send` shows that it already implements Android/iOS NFC card reading and a Rust/UniFFI passport reader (`send-crypto-ffi`) capable of PACE/BAC and SOD-hash-checked data-group extraction (including `DG11`), minimizing cross-repository integration cost.

## Decision

Prioritize **Base IdP consolidation (Axis A)** followed immediately by a **Verified-Identity-First IdP vertical slice (Axis C)** using `sorane-dev/send` for NFC intake and standard OIDC `verified_claims` for Web RP output, while holding Bounded Delegation (Axis B) ready for demand-driven activation.

### 1. Near-term delivery order

1. **Stage 1 — Base IdP consolidation (Axis A):**
   - Complete [ADR 0019](0019-bounded-delegation-core.md) Phase 4b-2 cleanup (`crates/auth/src/work/`, `crates/work-checkpoint-worker`, remaining OP `work_store`, and Wrangler Work bindings), following Phase 4b-1's retirement of Work copy/effect/git-host/source Workers, Work UI, and CI lanes (PR `#406`), and keep top-level docs (`README.md`, `docs/roadmap.md`, `docs/status.md`) aligned with the four-pillar IdP scope.
   - Close deferred real-device Passkey/OIDC/Vault acceptance (`#4`/`#5`/`#6`/`#112`) and document an explicit all-passkey-loss recovery policy and administrator continuity (`#114`).
   - Activate Zero-Knowledge `personal/name` UserInfo where appropriate and connect a second real RP alongside Docs RP to harden operational onboarding.

2. **Stage 2 — External NFC intake via `sorane-dev/send` (three Japanese ID document types):**
   - **Loose repository coupling:** Communicate strictly over a versioned HTTPS JSON intake contract between `sorane-dev/send` and `mikaki`. Add **no cross-repository Cargo dependency**; `sorane-dev/send` keeps its own Android/iOS NFC transports and `send-crypto-ffi` PACE/BAC reader, while Mikaki's [`crates/identity`](../../crates/identity) remains the authoritative server-side cryptographic verifier.
   - **Two-stage browser approval boundary:** Preserve the existing trust boundary where the native app POSTs raw signed evidence bytes, Mikaki independently verifies them and returns a short-lived `approval_url`, and the account owner reviews the verified attributes and approves linkage in the system browser under a live Mikaki Passkey SSO session. Ordinary OIDC tokens never acquire `/identity` linkage or write authority.
   - **`link_only` intake mode:** Add a `link_only` mode to intake so that clients not requesting an OID4VCI credential omit `holder_jwk` and polling. After browser approval, return the user to a verified App Link / Universal Link completion URL hosted on `sorane-send`'s own domain (for example, `send.sorane.dev`, kept separate from `app.mikaki.org` per [ADR 0018](0018-idp-focused-slimming.md)) with no secrets or identity attributes in query parameters.
   - **Document-specific intake rules (normalized into one model):**
     - **Japanese Passport (ICAO 9303 TD3):** Extend [`crates/identity`](../../crates/identity) and passport intake to accept optional `dg11` alongside required `dg1` and `sod`, raising the bounded intake request body cap as needed (for example, from 16 KiB to 32 KiB). Require `dg11` hash verification against `sod` and consistency checks against `dg1` before deriving 4-digit `birthdate`, `age_over_18`/`age_over_20`, or full name (`5F0E`). When `dg11` is absent (`6A82`), cleanly fall back to the DG1-only verified subset (`nationality`, MRZ `name`, `gender`, verified status, without unverified age predicates). `sorane-dev/send` must extract only `dg1`, `sod`, and optional `dg11`, and must **never** transmit `dg2` portraits to Mikaki. See [passport evidence](../passport-evidence.md).
     - **My Number Card (input-support AP, 券面事項入力補助AP):** Read `EF0002` and `EF0003` only; `EF0001` (individual number) must never be read. For V1 server-side `DF33` signature verification, `EF0003` (whose signed preimage contains `DF31`, the personal-number hash) is transmitted transiently solely for signature verification, zeroized in memory immediately after verification, and never persisted in D1, R2, or logs. Client-side verification with hardware attestation or zero-knowledge proofs remains future work. See [age predicates](../identity-age-predicates.md#my-number-evidence-decision-before-real-intake).
     - **Japanese Driving License (IC card, NPA §4):** Read fixed-size `DF1/EF01`, `DF1/EF02`, `DF2/EF01` (PIN2), and `EF07` for server-side signature verification. PINs remain on-device and are zeroized immediately. Portraits, registered domicile, and licence numbers are never retained. See [identity card issuance](../identity-card-issuance.md).
   - **Rollout order across documents:** Qualify **Passport** (`DG1` + optional `DG11` against pinned Japanese CSCA/CRL) end-to-end first. Bring **My Number Card** and **Driving License** onto the exact same `verified_claims` output once physical-card key/EF qualification (`#117`) and `IDENTITY_TRUSTED_KEYS` policy are completed.

3. **Stage 3 — Web RP output: OIDC for Identity Assurance 1.0 (`verified_claims`) minimal profile:**
   - **Standard envelope with honest `trust_framework`:** Adopt the standard OID4IDA 1.0 `verified_claims` UserInfo structure backed by a Mikaki-defined `trust_framework` identifier (for example, `https://mikaki.org/trust-framework/ic-document-pa/v1`). That framework specification must explicitly document the exact assurance limit: cryptographic Passive Authentication / static issuer-signed IC data verification linked by an authenticated account owner — **no face matching, no live chip possession proof, and not a government-certified eKYC or JPKI service**. This refines the adoption boundary in [identity assurance adoption](../identity-assurance-adoption.md) and [OP age predicates](../identity-op-age-and-civ.md).
   - **V1 claim set (UserInfo only; never in ID Tokens):** Target all 8 normalized claims across the three document types, subject to document availability and explicit per-RP, per-claim owner consent:
     - `age_over_18`
     - `age_over_20`
     - `birthdate`
     - `name`
     - `address` (`{"formatted": ...}`)
     - `gender`
     - `nationality`
     - `document_expiry_date`
     Consent for raw `birthdate` disclosure does not authorize `age_over_18`/`age_over_20` derivation, and vice versa.
   - **Strict separation from self-asserted Vault data:** Owner-entered Zero-Knowledge Vault `name` (served as top-level `name` via [`userinfo-claim-worker`](../../crates/userinfo-claim-worker)) must never be mixed with or promoted into document-verified `verified_claims.claims.name`.
   - **Request, response, and metadata contract:**
     - Require **authenticated PAR** (`private_key_jwt` + PKCE S256) carrying standard `claims` (`userinfo.verified_claims`). Allow direct requests for `age_over_18`/`age_over_20` without requiring ASC Draft syntax (retaining existing ASC support as optional compatibility).
     - Return **JSON UserInfo** by default; allow **signed JWT UserInfo (`application/jwt`)** for higher-assurance RPs.
     - Populate `verification` metadata (`trust_framework`, `time`, and `evidence` recording document kind, verification method, and expiry bounds) while excluding document numbers, personal numbers, `DF31`, raw EFs, portraits, and raw card signatures.
     - Enforce atomic fail-closed checks on consent withdrawal, linkage erasure, and key/CRL/document expiry.
   - **Discovery gate:** Do **not** advertise `verified_claims` or `claims_parameter_supported: true` in Discovery until implementation, negative-control tests (wrong issuer/RP, stale policy, expired/revoked key or CRL, missing/withdrawn consent, cross-document/unverified fallback), and a named Web RP interoperability test pass.

4. **Stage 4 — Demand-driven follow-ups:**
   - **External Wallet OID4VCI / HAIP** (`#116`, `#118`, `#119`, including future credential issuance into `sorane-dev/send`'s Wallet) follows once Web RP `verified_claims` is operational.
   - **Bounded Delegation** (`#352`, [ADR 0019](0019-bounded-delegation-core.md)) remains preserved as a portable core in [`crates/auth/src/delegation.rs`](../../crates/auth/src/delegation.rs) and advances to wire endpoints once a concrete AI agent and resource-server use case is selected.
   - **Capacity and distribution (Axis D):** Mixed/sustained capacity evaluation (`#106`–`#111`), RP onboarding SDKs, reusable crate publishing, and self-hosting ergonomics follow established multi-RP production operation.

## Consequences

- `sorane-dev/mikaki` and `sorane-dev/send` remain cleanly decoupled over a small HTTPS JSON intake contract while reusing `sorane-dev/send`'s existing cross-platform NFC and PACE/BAC passport capabilities.
- Web RPs can integrate verified identity attributes through standard OIDC (Passkey login + PAR + UserInfo `verified_claims`) without handling raw card data, portraits, or personal numbers.
- Assurance limits stay explicit and auditable: Passive Authentication is never misrepresented as face-matched eKYC, live-chip possession, or government-issued PID/JPKI, and self-asserted Vault attributes stay strictly isolated from verified claims.
- Keeping Bounded Delegation dormant until a concrete AI agent use case is chosen concentrates near-term effort on shipping a reliable, differentiated IdP core.
