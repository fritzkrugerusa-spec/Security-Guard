# Stable release and adoption plan

This plan separates product correctness from adoption. Popularity cannot be guaranteed. Security Guard can improve its odds by solving a narrow problem credibly, making the first useful result fast, publishing reproducible evidence, and making contributions unusually easy.

## Current evidence (2026-11-28)

- Strict TypeScript build and 36 automated tests pass locally on Linux.
- The npm tarball, executable entry, packaged Agent Skill, and clean local install have been smoke-tested.
- The CLI performs local deterministic checks, redacted secret scanning, resolved dependency inventory, opt-in OSV lookups, policy gates, reports, SBOMs, and safe skill installation.
- Thirteen external scanners have structured parsers; govulncheck and Syft are detection-only.
- Cross-platform workflow configuration exists but has not run in a hosted repository.
- The npm scope is not controlled or approved for publication, and no package has been published.

## Gate 1 — public preview (`0.2.x`)

Exit criteria:

1. Create the owner-controlled Git repository and npm scope; verify the final package name immediately before release.
2. Run the Linux, macOS, and Windows matrix for Node.js 20, 22, and 24. Fix every platform failure and retain the public logs.
3. Install the actual tarball with local, global, and `npx` flows in clean environments; validate every packaged skill resource and CLI exit code.
4. Run supported external scanners as real binaries, record tested versions and platforms, and downgrade any incompatible adapter claim.
5. Add end-to-end tests for malformed scanner output, timeouts, output limits, history redaction, and rollback after interrupted installation.
6. Review third-party licenses, privacy behavior, network gates, action commit pins, and npm provenance configuration.

The preview can ship with documented limitations. It must not use the `latest` tag until its installation path and basic scans pass on all three operating systems.

## Gate 2 — useful beta (`0.5.x`)

Exit criteria:

1. Complete exact resolved-version support for pnpm, Yarn, Poetry, uv, Maven, Gradle, and remaining promised lockfile formats.
2. Add normalized, cached, rate-limited intelligence for CISA KEV and EPSS first; add other sources only with documented licensing and deduplication tests.
3. Complete govulncheck and Syft integrations, Docker Compose/GitLab CI coverage, and at least one maintained AST/data-flow workflow per priority language.
4. Build a licensed, checksummed vulnerable/secure corpus. Publish recall, precision, runtime, false-positive definitions, and every known limitation—never a synthetic score.
5. Add reviewable patch generation for a small, explicitly supported rule subset with approval, regression tests, and scanner-backed verification.
6. Stabilize the rules and plugin schemas with migration policy and executable contributor examples.

## Gate 3 — release candidate (`1.0.0-rc.x`)

Exit criteria:

1. Freeze the CLI, report, policy, baseline, rule, and plugin schemas; document compatibility and migrations.
2. Complete an independent security review focused on traversal, symlinks, archive handling, command arguments, report injection, secret handling, installers, plugins, and malicious repositories.
3. Add fuzz/property testing for parsers and path boundaries, plus load tests for oversized repositories and scanner crashes.
4. Run reproducible accuracy and performance benchmarks on all supported operating systems and publish checksums and raw results.
5. Resolve every release-blocking defect; document accepted residual risks and unsupported ecosystems.
6. Test upgrade and uninstall from every published preview/beta version without overwriting unrelated files.

## Gate 4 — stable (`1.0.0`)

Stable requires all acceptance criteria to be demonstrated by public CI or reproducible local evidence, no open critical/high release blocker, an owner-approved threat model and privacy review, an incident/revocation procedure, signed release notes and checksums, npm provenance, and explicit owner approval to publish.

## Adoption sequence

The sharpest positioning is: **local-first security for AI-built applications and agent tooling, with no account and no source upload**. General-purpose SAST is crowded; MCP, Agent Skills, permission boundaries, and safe orchestration are the differentiator.

1. Make first value take under three minutes: one install command, one offline scan, one concise finding, one fix/verify loop.
2. Publish a reproducible demo repository containing paired vulnerable and secure fixtures. Generate every screenshot and terminal sample from a tagged release.
3. Ship a minimal GitHub Actions example and SARIF upload guide, then verify it in a public repository.
4. Publish an honest comparison matrix against individual scanners: emphasize orchestration, redaction, policy, agent audits, and offline use rather than claiming superior detection without data.
5. Turn rules and adapters into the contribution loop: small fixtures, one-command tests, documented review criteria, and real good-first issues.
6. Release short technical write-ups for concrete findings (for example MCP shell boundaries or prompt-injection trust), linking to reproducible rules—not generic security content.
7. Submit to relevant agent-skill catalogs and open-source lists only after their documented requirements are met. Never automate stars, reviews, downloads, or outreach.

Track activation rate (install to first completed scan), time to first actionable finding, CI retention, suppression/false-positive rate, repeat contributors, adapter compatibility, and issue response time. Do not use stars as a quality metric or invent adoption numbers.

## Immediate critical path

The next engineering batch is: real-binary adapter integration tests, missing lockfile ecosystems, cross-platform hosted CI, and release-owner/package-scope setup. The next adoption batch is: a tagged three-minute demo, a verified CI/SARIF example, and an evidence-based benchmark page. Publication remains blocked until the owner explicitly approves it.
