# Mikaki

Mikaki is an experimental, privacy-preserving Identity Provider (IdP) built primarily in Rust. Under [ADR 0018](docs/adr/0018-idp-focused-slimming.md), [ADR 0019](docs/adr/0019-bounded-delegation-core.md), and [ADR 0020](docs/adr/0020-verified-identity-idp-profile.md), its scope focuses on four pillars: (1) a portable WebAuthn verifier and Passkey/OIDC OP core (FAPI 2.0 readiness, DBSC, Back-Channel Logout), (2) Japanese IC document verification and OID4VCI/HAIP credential issuance (`crates/identity`), (3) minimal Zero-Knowledge UserInfo selective disclosure (`personal/name` via `userinfo-claim-worker` and Passkey PRF custody), and (4) portable standard-protocol bounded delegation cores (`crates/auth/src/delegation.rs` and `crates/oidc/src/token_exchange.rs`, retained for future concrete AI agent/RS use cases). The near-term product direction prioritizes base OP real-account readiness followed by a Verified-Identity-First flow via external `sorane-dev/send` NFC intake and Web RP OID4IDA `verified_claims` UserInfo (accepted design, not yet implemented). Vault screens include unsaved-edit protection, deletion confirmation, a local idle/absolute display lock, and session checks on tab return; see the [session lifecycle and its limits](docs/session-lifecycle.md).

> **Development prototype:** The OP Worker and one administrator account are deployed. One web RP and one native public client are registered. Signed Android ordinary OIDC login and app return are verified; the web RP flow, real-device Vault/PRF acceptance, key-loss recovery policy, and ADR 0020 verified-identity profile remain open. Remaining repository-work orchestration cleanup is scheduled under ADR 0019 Phase 4b-2 (following Phase 4b-1 in `#406`). Do not use Mikaki to protect real user accounts. See [project status](docs/status.md) for verified behavior and release gaps.

## Start here

| Task                             | Guide                                                                                                                                                    |
| -------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Run locally                      | [Getting started](docs/getting-started.md)                                                                                                               |
| Integrate an application         | [RP integration](docs/rp-integration.md)                                                                                                                 |
| Review the product UI            | [Login preview](docs/login-ui-preview.md), [Vault and account screens](docs/product-ui-preview.md), and [product quality gates](docs/product-quality.md) |
| Review test coverage and CI      | [Product test evidence and limits](docs/test-quality.md)                                                                                                 |
| Prepare release or recovery      | [Verified Worker upload inputs, migration rehearsal and operating gates](docs/release-and-recovery.md)                                                   |
| Understand the design            | [Architecture](docs/architecture.md) and [decisions](docs/adr/README.md)                                                                                 |
| Operate a deployment             | [Cloudflare deployment](docs/cloudflare-deployment.md)                                                                                                   |
| Browse current and proposed work | [Documentation](docs/README.md) and [roadmap](docs/roadmap.md)                                                                                           |

Changes are recorded in the [changelog](CHANGELOG.md). Report vulnerabilities through the [security policy](SECURITY.md). The project is available under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

## Project metrics

The charts track implementation and test code size and native Rust coverage. See the [measurement scope](metrics/README.md) and [dependency inventory](metrics/dependency-inventory.md) for what they include.

![Codebase growth: implementation and test source lines](metrics/code-size.svg)

![Native Rust coverage over time](metrics/coverage.svg)

Current product implementations and model-test limits are mapped in [implementation authorities](docs/implementation-authorities.md). The locally verified [storage ownership change](docs/adr/0015-service-data-ownership.md) requires an ordered OP/downstream rollout before production activation.
