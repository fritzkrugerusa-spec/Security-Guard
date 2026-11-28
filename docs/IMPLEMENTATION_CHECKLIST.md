# Implementation checklist

This checklist reflects verified functionality, not aspirational marketing.

## Phase 1 — discovery and design

- [x] Inspect the supplied workspace. It contained no project checkout or source files on 2026-11-28.
- [x] Verify the Agent Skills file format against the official specification.
- [x] Verify official skill locations for Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI, OpenCode, and Cline.
- [x] Record unverified agents rather than guessing installation locations.
- [x] Define strict TypeScript module boundaries and threat model.

## Phase 2 — executable and installation

- [x] Build the `security-guard` executable and command hierarchy.
- [x] Add safe project/global install, uninstall, status, detection, and doctor workflows.
- [x] Add atomic writes, ownership manifests, backups, and overwrite confirmation.
- [x] Add project/language/framework/CI/agent detection.

## Phase 3 — deterministic security core

- [x] Add bounded, symlink-safe file discovery.
- [x] Add redacted secret detection with stable fingerprints.
- [x] Add code and configuration rules with CWE/OWASP mappings and confidence labels.
- [x] Add resolved dependency extraction, authorized OSV queries, persistent ignored cache, and offline freshness reporting.
- [x] Add policy, exclusions, reasoned/expiring suppressions, and path-free reviewed baselines.

## Phase 4 — scanner adapters

- [x] Add safe process execution with fixed argument arrays, version checks, timeouts, and output limits.
- [x] Add Semgrep, Gitleaks, OSV-Scanner, Trivy, Bandit, pip-audit, npm audit, cargo-audit, govulncheck, Checkov, Syft, Grype, Hadolint, ShellCheck, and TruffleHog descriptors.
- [x] Parse structured results from Semgrep, Gitleaks, TruffleHog, OSV-Scanner, Trivy, Bandit, pip-audit, npm audit, cargo-audit, Checkov, Grype, Hadolint, and ShellCheck.
- [x] Add redaction-safe Gitleaks directory and Git-history workflows.
- [ ] Add structured govulncheck and Syft adapters and verify supported binary versions in clean environments.

## Phase 5 — specialized coverage

- [x] Add initial MCP/Agent Skills checks that inspect configuration without running servers.
- [x] Add initial Docker build, Kubernetes, Terraform, and GitHub Actions rules.
- [ ] Add Docker Compose, GitLab CI, and cloud-provider-specific rules.
- [ ] Document and test remaining cloud-provider and memory-safety coverage gaps.

## Phase 6 — remediation, verification, and reports

- [x] Add terminal, JSON, Markdown, HTML, and SARIF output.
- [x] Add CycloneDX and SPDX generation from resolved dependencies.
- [x] Add reviewable remediation plans and explicit verification states. (Automatic project-specific diff generation remains open.)
- [x] Add predictable exit codes and CI thresholds.

## Phase 7 — validation

- [x] Unit and integration tests for scanners, policies, redaction, installers, and reporters.
- [x] Runtime vulnerable and secure fixtures, including malformed and oversized inputs.
- [x] Package-tarball build, content, executable, and clean-install smoke test on the current Linux environment.
- [x] Reproducible local performance benchmark harness; publish no result until it is executed on a named, checksummed corpus.
- [ ] Execute tarball and scanner compatibility tests on Windows and macOS CI.
- [ ] Create a labeled accuracy corpus and publish reproducible precision/recall methodology and results.
- [x] Windows, macOS, and Linux CI configuration (execution awaits repository hosting).

## Phase 8 — release readiness

- [x] Complete initial community and security documentation.
- [ ] Verify the final npm scope/name with the repository owner immediately before publication. Registry returned 404 for the proposed name on 2026-11-28; scope ownership is unverified.
- [x] Prepare protected-environment trusted publishing and provenance workflow; activation awaits repository/npm configuration.
- [ ] Obtain explicit owner approval before any publication.
- [ ] Complete the measurable preview, beta, release-candidate, and stable gates in `docs/RELEASE_PLAN.md`.
