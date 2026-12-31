# Conformance CI Matrix and Certification Readiness

> **Qualification notice (`CODE-PRIN-02`):** This document summarizes isolated local-suite CI regression baselines and preparation steps for external certification submissions. Automated CI passes are **not** formal OpenID Foundation or FIDO Alliance certifications, physical Wallet verifications, production trust/revocation approvals, or production-edge TLS qualifications. Non-passing verdicts (`REVIEW`, `WARNING`, `SKIPPED`, and `HOST_REJECTED_PENDING_SCREEN`) remain strictly separate from `PASSED` / `OFFICIAL_PASSED`.

## Pinned CI Conformance Matrix

| Workflow | Trigger tiers | Suite / Tool pin | Plans / Targets | Expected verdict counts (`full`) |
| --- | --- | --- | --- | --- |
| [`oidc-conformance.yml`](../.github/workflows/oidc-conformance.yml) | PR & `main` push (`smoke`); daily & manual (`full`) | OIDF Conformance Suite `release-v5.3.7` (`5390a91`, `sha256:3cd41969bc11b874619c7750988c4ace7ec9d8b9dc985c2533a63aeaf62dd713`) | `config` (1), `basic` (35), `rp-initiated-logout` (11), `backchannel-logout` (2), `fapi2` (53) — **102 modules** | `config`: `PASSED: 1` · `basic`: `PASSED: 22, REVIEW: 4, WARNING: 2, SKIPPED: 7` · `rp-initiated-logout`: `PASSED: 3, REVIEW: 8` · `backchannel-logout`: `PASSED: 2` · `fapi2`: `PASSED: 45, REVIEW: 4, SKIPPED: 4` |
| [`haip-conformance.yml`](../.github/workflows/haip-conformance.yml) | PR & `main` push (`smoke` + `wallet` + `eudi-interop`); daily & manual (`full`) | OIDF Conformance Suite `release-v5.3.7` (`5390a91`, same digest) | `issuer-sd-jwt` (61), `issuer-mdoc` (61) — **122 Issuer runs** (`--full-plan`) | `issuer-sd-jwt`: `PASSED: 56, REVIEW: 2, WARNING: 0, SKIPPED: 3` · `issuer-mdoc`: `PASSED: 56, REVIEW: 2, WARNING: 0, SKIPPED: 3` |
| [`haip-conformance.yml`](../.github/workflows/haip-conformance.yml) (`wallet`) | Every HAIP trigger | OIDF Conformance Suite `release-v5.3.7` (`5390a91`, same digest) | `oid4vp-1final-wallet-haip-test-plan` (`dc+sd-jwt` & `mso_mdoc`, `direct_post.jwt`, `x509_hash`, `custom`) — **32 runs** | `OFFICIAL_PASSED: 22, HOST_REJECTED_PENDING_SCREEN: 10, FAILED: 0, UNFINISHED: 0` |
| [`haip-conformance.yml`](../.github/workflows/haip-conformance.yml) (`eudi-interop`) | Every HAIP trigger | `dominikschlosser/eudi-dev@7129ed52ab5f39d657f3c48cd595d5343c7f420c` | Unmodified CLI (`public`, `haip-attestation`) & software-attester patched (`haip-dedicated-attester`, `haip-dedicated-jwt`) | Sanitized `eudi-*-summary.json` reports kept separate by qualification level |
| [`ci.yml`](../.github/workflows/ci.yml) (`core`) | Every PR & `main` push | Policy tests + Native/Wasm FIDO2 conformance adapter HTTP/MDS regressions | `test:oidc-conformance-policy`, `test:haip-conformance-policy`, `test:fido2-conformance-adapter` | Pass/fail gate; recorded FIDO2 Conformance Tools 1.9.2 dev run is 167/167 (`mds3.0`) per [WebAuthn certification readiness](webauthn-certification-readiness.md) |

Baseline definitions live in [`oidc-conformance-baseline.json`](../local/conformance/oidc-conformance-baseline.json) and [`haip-conformance-baseline.json`](../local/conformance/haip-conformance-baseline.json). Evaluators ([`oidc-conformance-policy.ts`](../local/conformance/oidc-conformance-policy.ts), [`haip-conformance-policy.ts`](../local/conformance/haip-conformance-policy.ts)) fail closed on suite tag/revision drift, missing/extra modules, timeouts, `FAILURE` entries, downgrade regressions, or unrecorded verdict upgrades.

## Non-`PASSED` Module Inventory

### OIDC (`basic`, `rp-initiated-logout`, `fapi2`)

| Plan | Module | Expected verdict | Reason |
| --- | --- | --- | --- |
| `basic` | `oidcc-prompt-login` | `REVIEW` | Uploaded passkey login prompt screenshot requires manual inspection. |
| `basic` | `oidcc-max-age-1` | `REVIEW` | Uploaded re-authentication prompt screenshot requires manual inspection. |
| `basic` | `oidcc-ensure-registered-redirect-uri` | `REVIEW` | Uploaded unregistered redirect URI error page screenshot requires manual inspection. |
| `basic` | `oidcc-ensure-request-object-with-redirect-uri` | `REVIEW` | Uploaded unregistered redirect URI error page screenshot requires manual inspection. |
| `basic` | `oidcc-claims-essential` | `WARNING` | Voluntary `name` claim is withheld without Vault consent; no placeholder value is fabricated. |
| `basic` | `oidcc-scope-profile` | `WARNING` | Discovery advertises `profile` without releasing unconsented Vault attributes (`sub` only). |
| `basic` | `oidcc-scope-email`, `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all`, `oidcc-alternate-happy-flow` | `SKIPPED` | Optional scopes/alternate claims are not advertised by this conformance profile. |
| `basic` | `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | `SKIPPED` | Request objects are not supported by this conformance profile. |
| `basic` | `oidcc-refresh-token` | `SKIPPED` | Refresh tokens are not issued by this conformance profile. |
| `rp-initiated-logout` | 8 negative/no-redirect logout modules (`bad-post-logout-redirect-uri`, `modified-id-token-hint`, `no-id-token-hint`, `no-params`, `no-post-logout-redirect-uri`, `only-state`, `query-added-to-post-logout-redirect-uri`, `bad-id-token-hint`) | `REVIEW` | Uploaded logout confirmation/completion or error page screenshots require manual inspection. |
| `fapi2` | `fapi2-security-profile-final-ensure-unsigned-authorization-request-without-using-par-fails` | `REVIEW` | Uploaded direct-authorization-without-PAR error page screenshot requires manual inspection. |
| `fapi2` | `fapi2-security-profile-final-par-attempt-reuse-request_uri` | `REVIEW` | Uploaded reused PAR `request_uri` error page screenshot requires manual inspection. |
| `fapi2` | `fapi2-security-profile-final-par-attempt-to-use-expired-request_uri` | `REVIEW` | Uploaded expired PAR `request_uri` error page screenshot after 300s wait requires manual inspection. |
| `fapi2` | `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` | `REVIEW` | Uploaded cross-client PAR error page screenshot requires manual inspection. |
| `fapi2` | `fapi2-security-profile-final-test-claims-parameter-identity-claims` | `SKIPPED` | Discovery advertises `claims_parameter_supported: false`. |
| `fapi2` | `fapi2-security-profile-final-ensure-signed-client-assertion-with-RS256-fails` | `SKIPPED` | ES256-only client key registration; suite skips RSA RS256 negative test. |
| `fapi2` | `fapi2-security-profile-final-ensure-holder-of-key-required-at-non-alias-token-endpoint` | `SKIPPED` | No separate `mtls_endpoint_aliases.token_endpoint` advertised; profile uses DPoP + `private_key_jwt`. |
| `fapi2` | `fapi2-security-profile-final-refresh-token` | `SKIPPED` | Refresh tokens are not issued; discovery advertises `authorization_code` only. |

### HAIP Issuer (`issuer-sd-jwt` and `issuer-mdoc`, `--full-plan`)

| Module | Expected verdict | Reason |
| --- | --- | --- |
| `oid4vci-1_0-issuer-metadata-test-signed` | `SKIPPED` | Credential issuer metadata is unsigned in this HAIP profile. |
| `oid4vci-1_0-issuer-batch-issuance` | `SKIPPED` | Single-key issuance profile does not advertise `batch_credential_issuance`. |
| `fapi2-security-profile-final-refresh-token` | `SKIPPED` | Refresh tokens are not issued by this HAIP profile. |
| `fapi2-security-profile-final-ensure-unsigned-authorization-request-without-using-par-fails` | `REVIEW` | Bilingual HTML `400` error page screenshot uploaded for manual inspection (`authorization_par_error_page`). |
| `fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client` | `REVIEW` | Bilingual HTML `400` error page screenshot uploaded for manual inspection (`authorization_par_error_page`). |

### HAIP Wallet (`wallet`, `dc+sd-jwt` and `mso_mdoc`, `direct_post.jwt`)

| Module | Expected classification | Notes |
| --- | --- | --- |
| `oid4vp-1final-wallet-negative-test-invalid-request-object-signature` | `HOST_REJECTED_PENDING_SCREEN` | Host core silently rejects; requires physical Wallet error-screen screenshot for OIDF submission. |
| `oid4vp-1final-wallet-negative-test-invalid-request-object-typ` | `HOST_REJECTED_PENDING_SCREEN` | Added in `v5.3.7`; host core silently rejects invalid `typ`; requires physical Wallet error-screen screenshot. |
| `oid4vp-1final-wallet-negative-test-missing-request-object-typ` | `HOST_REJECTED_PENDING_SCREEN` | Added in `v5.3.7`; host core silently rejects missing `typ`; requires physical Wallet error-screen screenshot. |
| `oid4vp-1final-wallet-negative-test-mismatched-client-id` | `HOST_REJECTED_PENDING_SCREEN` | Host core silently rejects; requires physical Wallet error-screen screenshot for OIDF submission. |
| `oid4vp-1final-wallet-negative-test-claim-not-in-credential` | `HOST_REJECTED_PENDING_SCREEN` | Added in `v5.3.7`; host core conservatively rejects unknown claim without returning a `vp_token` (`PENDING_REAL_WALLET_ERROR_SCREEN_OR_PROTOCOL_ERROR_RESPONSE`). |

The following modules in `oid4vp-1final-wallet-haip-test-plan` are not applicable to the current host `credential_type=custom` + `direct_post.jwt` profile and are tracked separately from passing coverage: `all-mandatory-claims` (non-`custom`), `age-over-18` (non-`custom`/non-`eudi_pid`), `pid-claims-path-*` (PID-specific nested claim paths), `wrong-expected-origins` (DC API only), `multi-signed-one-invalid-signature` (`request_uri_multisigned` / DC API only), and `invalid-client-id-prefix` (non-`x509_hash` error screen).

## Evidence Collection and Submission Packet

- **What CI uploads:** sanitized `result.json` and `summary.md` artifacts only (commit SHA, build/lockfile SHA-256 fingerprints, suite tag/revision, and verdict counts). Private keys, passkeys, client secrets, disposable PKI, and raw suite logs remain ignored under `local/generated/` and are never uploaded.
- **Generating full raw submission archives locally:** after building the Worker bundle (`npm run generate:i18n && npm run build:policy && worker-build --release crates/worker`) and Wallet examples (`cargo build -p mikaki-identity --example haip_wallet --example age_presentation_fixture --example issuance_wallet --locked` plus `oid4vp_transport`), export the test plan archives (raw logs + uploaded screenshots) directly from the local suite UI or API after running:

```sh
# OIDC / FAPI2 (port 8443)
docker compose -p mikaki-oidc-conformance -f local/conformance/oidc-suite.compose.yml up -d
node local/conformance/run-oidc-conformance-ci.ts --plan basic --mode full --suite-url https://localhost:8443 --output-dir artifacts/oidc-conformance/basic
node local/conformance/run-oidc-conformance-ci.ts --plan fapi2 --mode full --suite-url https://localhost:8443 --output-dir artifacts/oidc-conformance/fapi2
docker compose -p mikaki-oidc-conformance -f local/conformance/oidc-suite.compose.yml down -v --remove-orphans

# HAIP Issuer --full-plan (port 9443, includes loopback mdoc IACA CRL server)
docker compose -p mikaki-haip-conformance -f local/conformance/haip-suite.compose.yml up -d
node local/conformance/run-haip-conformance-ci.ts --target issuer-sd-jwt --mode full --suite-url https://localhost:9443 --output-dir artifacts/haip-conformance/issuer-sd-jwt
node local/conformance/run-haip-conformance-ci.ts --target issuer-mdoc --mode full --suite-url https://localhost:9443 --output-dir artifacts/haip-conformance/issuer-mdoc

# HAIP Wallet (port 9443, includes loopback mdoc IACA CRL server)
node local/conformance/run-haip-conformance-ci.ts --target wallet --mode full --suite-url https://localhost:9443 --output-dir artifacts/haip-conformance/wallet
docker compose -p mikaki-haip-conformance -f local/conformance/haip-suite.compose.yml down -v --remove-orphans
```

For FIDO2 Server certification preparation (Tools 1.9.2, MDS 3.1.1 gate, and Secretariat interoperability rules), see [webauthn-certification-readiness.md](webauthn-certification-readiness.md).

## Pre-Submission Gates

Before sending any OIDF or FIDO certification submission (none has been submitted):

1. **Official hosted suite & deployed target:** run the final submission plans on the official hosted OpenID Foundation Conformance Suite (`https://www.certification.openid.net`) against the actual deployed HTTPS endpoint (not local dev-mode TLS or disposable fixtures).
2. **Production PKI & revocation endpoints:** replace the disposable credential CA and loopback `application/pkix-crl` server with production IACA/DS certificates and publicly reachable ISO/IEC 18013-5 Table B.10 CRL / status-list endpoints.
3. **Manual `REVIEW` evidence:** inspect every uploaded screenshot for `REVIEW` modules (passkey prompts, re-authentication, unregistered redirect URI, logout pages, direct-without-PAR, and cross-client PAR).
4. **Physical device & real-passkey runs:** capture real Wallet error-screen screenshots for all `HOST_REJECTED_PENDING_SCREEN` modules and complete hardware-backed key attestation / physical card checks (`#117`, `#118`, `#119`, `#120`).
5. **Applicant & legal approval:** prepare legal entity/contact details, exact product/profile scope statements, agreement reviews, and fee approvals; never submit externally without explicit user sign-off.
