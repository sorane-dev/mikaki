# SonarQube Cloud evaluation (retired)

**Status:** Retired on 2026-12-20 during the repository transfer from `masanork/mikaki` to `sorane-dev/mikaki`.

## Summary

Mikaki previously evaluated SonarQube Cloud (`masanork_mikaki`, connected on 2026-10-17) as a non-blocking `continue-on-error: true` CI job. During the transfer to `sorane-dev/mikaki`, the integration was retired rather than re-linked under a new organization because:

- Initial findings were dominated by reviewed false positives or intentional protocol/CLI boundaries (see the [initial findings review](sonarqube-triage.md)), and creating a new organization project would discard the Cloud-side dispositions.
- The job remained advisory after two months, while existing CI gates (`cargo clippy -D warnings`, `unsafe_code = "forbid"`, OSV/RustSec/npm advisory audits, fuzzing, and OIDF/FIDO2 conformance) remain active.
- No other repository in `sorane-dev` uses SonarQube Cloud, avoiding an unnecessary third-party GitHub App installation on the organization.

## What was removed

- The `sonar` job and `Export SonarQube analysis reports` step in [CI](../.github/workflows/ci.yml).
- The Clippy JSON report tee in `jobs.core` (restored to `cargo clippy --locked --workspace --all-targets -- -D warnings`).
- `sonar-project.properties` and `scripts/lcov-for-sonar.{mjs,test.mjs}`.
- GitHub Actions repository secret `SONAR_TOKEN` and variables `SONAR_ORGANIZATION` and `SONAR_PROJECT_KEY` on `sorane-dev/mikaki`.

The `cargo llvm-cov ... --lcov` report step in `jobs.core` remains intact (see [test evidence and limits](test-quality.md)). Existing `// NOSONAR:` rationale comments in scripts and `crates/helpdesk-rp/oidc.ts` are retained unchanged as inline documentation and to preserve vendored file digests.

## Historical records

- [Initial findings review](sonarqube-triage.md)
- [2026-10-17 triage inventory](sonarqube-triage-2026-10-17.json)
