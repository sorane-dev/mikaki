# AGENTS.md — `sorane-dev/mikaki`

This repository provides `mikaki` (Passkey/WebAuthn, OIDC, client-encrypted Owner Vault, AI delegation & consent, and passport CSCA/HAIP verification).

- **Conformance Tier**: Tier 1 (High-Assurance Identity, Vault, AI Consent)
- **License**: `MIT OR Apache-2.0` (clean-room only; never copy code from `AGPL-3.0-only` or CLA-restricted repositories)

## Normative Hierarchy

Follow the `sorane-dev` English-canonical normative hierarchy hosted in [`sorane-dev/sorane`](https://github.com/sorane-dev/sorane) together with this repository's operational contracts:

1. **`SORANE-SEC-GL`**: https://sorane.dev/security/toc.html
2. **`SORANE-ARCH`**: https://sorane.dev/architecture/toc.html
3. **`SORANE-CODE`**: https://sorane.dev/coding-practice/toc.html
4. **Repository Development & Security CI Guides**: [docs/contributing.md](docs/contributing.md) and [docs/security-ci.md](docs/security-ci.md)

## Repository Invariants

- **Layered dependency direction**: Maintain `Worker -> OIDC -> auth -> WebAuthn`; keep HTTP, D1, Workers, wall-clock time, and randomness outside portable verifier crates.
- **Atomic authorization (`CODE-WEB-03`)**: Never treat Rust types alone as proof of D1/R2 atomicity; enforce owner, revocation, and account-epoch predicates atomically in persistence queries and verify via `npm run test:security-authorization`.
- **Claim vs. evidence (`CODE-PRIN-02`)**: Mark proposed, locally verified, and deployed claims separately; a skipped or cancelled CI lane does not qualify a change.
- **Security CI triad (`CODE-CI-02`)**: Keep Gitleaks, zizmor (Medium+), and OSV-Scanner passing with exact, expiring, reviewed exceptions only; never add path-wide secret ignores.

## Local Verification

```bash
cargo test --workspace
npm run check:node
npm run check:docs
npm run test:security-authorization
```
