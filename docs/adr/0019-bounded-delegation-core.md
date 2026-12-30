# Retain IdP bounded delegation core and retire repository-work orchestration

**Status:** Accepted, 2026-12-30. Supersedes the repository-work orchestration scope of [ADR 0016](0016-personal-context-and-workload-delegation.md) and [ADR 0017](0017-work-administration-policy.md); extends [ADR 0018](0018-idp-focused-slimming.md).

## Context

[ADR 0018](0018-idp-focused-slimming.md) focused Mikaki on three Identity Provider responsibilities—Passkey/OIDC OP core, OID4VCI/HAIP credential issuance, and zero-knowledge UserInfo selective disclosure—and retired overlapping first-party end-user client layers (`apps/mikaki-client`, MLS Chat beta, and generic Owner Vault notes/search/Agent Worker). Work Delegation ([ADR 0016](0016-personal-context-and-workload-delegation.md), [ADR 0017](0017-work-administration-policy.md)) was left opt-in for separate evaluation.

In practice, Work Delegation bundles two distinct layers:

1. **IdP bounded delegation authority:** separating Owner, Workload, and Run identities; binding explicit human consent records (`#352`) to authoritative grants; issuing sender-constrained, short-lived tokens using standard protocols (RFC 9396 RAR, RFC 8693 OAuth Token Exchange, RFC 9449 DPoP); AuthZEN-shaped ABAC policy evaluation; revocation; and audit.
2. **Repository-work execution and copy orchestration:** five dedicated Worker crates (`crates/work-copy-worker`, `crates/work-effect-worker`, `crates/work-git-host-worker`, `crates/work-source-worker`, `crates/work-checkpoint-worker`), OP Work endpoints (`crates/worker/src/work_*.rs`, `crates/worker/src/work_store/`) and UI (`crates/worker/ui/work-*`), parentless Git snapshot copying, sealed container Git hosting, 12 production Work service bindings, `WORK_CREDENTIAL_KEY_V1`, three dedicated CI qualification lanes (`work-authority`, `work-effects`, `work-product`), and roughly 35,000 lines of workflow tests and operator scripts.

While Work schema, checkpointing, preparation review, and copy-consent screens were enrolled for testing ([work-production-activation.md](../work-production-activation.md)), productive copying, concrete AI execution, and upstream adoption (`#199`–`#202`) have remained disabled (`WORK_COPY_EXECUTION_ENABLED=false`). Continuing to build and operate a custom Git-copy and execution orchestrator inside Mikaki pulls engineering effort away from the IdP core and conflicts with [ADR 0018](0018-idp-focused-slimming.md)'s boundary, whereas standard-protocol bounded delegation directly strengthens Mikaki as an IdP for both human users and AI agents.

## Decision

Retain and standardize the IdP bounded delegation layer as Mikaki's fourth core responsibility, and retire the repository-work orchestration layer in Git history (ADR 0018 Step 4) without extracting it into a separate repository.

1. **Establish Bounded Delegation as Mikaki's fourth IdP pillar (standard-protocol only):**
   - Mikaki's core scope becomes: (1) Passkey / OIDC OP core (including FAPI 2.0 readiness, DBSC, Access integration, and Back-Channel Logout), (2) OID4VCI / HAIP credential issuance, (3) zero-knowledge UserInfo selective disclosure (`userinfo-claim-worker`), and (4) standard-protocol bounded delegation.
   - Retain and evolve `crates/oidc` protocol primitives (DPoP RFC 9449, PAR, `private_key_jwt`), extending toward RFC 8693 Token Exchange and RFC 9396 RAR profiles.
   - Extract and preserve resource-agnostic delegation and AuthZEN-shaped evaluation logic from `crates/auth/src/work/delegation.rs` and `crates/worker/src/vault_authzen.rs`, decoupling Owner, Workload, Run, Grant, narrowing, and revocation rules from Git and Cloudflare Artifacts concepts.
   - Advance Issue `#352` (machine-readable human consent records bound to authoritative grants and runtime enforcement) and qualify the bounded delegation profile first against an isolated **standard-protocol reference RP/RS** (RAR consent -> Token Exchange / DPoP-bound short-lived access token -> runtime verification -> revocation), rather than coupling to a proprietary launcher or Git host. External agents, MCP servers, and Sorane applications integrate strictly over standard protocols.

2. **Retire repository-work orchestration in three ordered phases (ADR 0018 Step 4):**
   - **Phase 4a — Extract reusable delegation core:** Decouple and retain portable delegation, grant, and AuthZEN-shaped evaluation primitives before removing Work orchestration crates.
   - **Phase 4b — Retire Work orchestration code, Workers, UI, and CI lanes:** Remove `crates/work-copy-worker`, `crates/work-effect-worker`, `crates/work-git-host-worker`, `crates/work-source-worker`, `crates/work-checkpoint-worker`, OP Work UI (`crates/worker/ui/work-*`), OP Work copy/source/preparation/effect endpoints (`crates/worker/src/work_*`, `crates/worker/src/work_store/`), Git/Artifacts-specific modules in `crates/auth/src/work/`, the three Work CI qualification jobs (`work-authority`, `work-effects`, `work-product`), and their workflow tests and scripts. In an ordered production rollout, remove retired `WORK_*` variables, `WORK_CREDENTIAL_KEY_V1`, and retired Work service bindings from `crates/worker/wrangler.production.jsonc` (updating the byte pin in `scripts/audit-email-bridge-schema.mjs`).
   - **Phase 4c — Production D1 schema and checkpoint decommissioning (separate reviewed rollout):** Following [ADR 0018](0018-idp-focused-slimming.md) Step 2 (`messaging_*`), retain `crates/worker/work-migrations/` and `scripts/production-work-schema.ts` strictly as a read-only production D1 schema-audit baseline during Phase 4b. Decommission historical `work_*` tables, `work_schema_migrations`, and the `WorkCheckpointService` Durable Object namespace only through a separate reviewed migration and operator procedure.

3. **Align status, roadmap, and issue tracking:**
   - Supersede repository-work execution issues (`#199`–`#202`) under this ADR as retirement proceeds.
   - Keep `#352` as the active entry point for the bounded delegation core and standard-protocol reference RP/RS.
   - Refresh `README.md`, `docs/status.md`, and `docs/roadmap.md` to reflect Mikaki's four-pillar IdP scope.

## Consequences

- Mikaki stays focused on four cohesive IdP responsibilities while significantly reducing CI runtime, dependency surface, and maintenance overhead.
- Historical Work Delegation design documents (`docs/adr/0016-personal-context-and-workload-delegation.md`, `docs/adr/0017-work-administration-policy.md`, `docs/work-*.md`, and `docs/workload-*.md`) remain preserved for traceability; retired relative paths convert to non-link inline references when Phase 4b lands.
- Existing production accounts, Passkeys, SSO sessions, Owner Vault (`personal/name`), and OID4VCI/HAIP configuration remain unaffected; production D1 and checkpoint decommissioning stays separately gated.
- Any future Git or Artifacts execution orchestrator belongs in a dedicated external application consuming Mikaki over standard OAuth/OIDC/delegation interfaces.
