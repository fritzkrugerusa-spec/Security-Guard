# Security Guard roadmap

## Starting point

The supplied `/workspace` contained no Security Guard checkout, Git history, source, tests, or documentation. Consequently, there was no previous functionality to preserve or architecture to audit. Version `0.1.0` is a clean bootstrap. Future migrations must inventory and preserve existing behavior before restructuring it.

## Architecture decisions

Security Guard is a publishable npm package backed by strict TypeScript modules under `packages/`. The CLI is only an orchestration layer. Scanning, policy, installation, reporting, intelligence, and plugin contracts remain independently testable. All scans are local and read-only by default; online vulnerability lookups require `--online`; no scanner executes the target project.

File traversal is bounded by a canonical root. Symbolic links are skipped by default. External tools run through argument arrays without a shell, with time and output limits. Findings carry evidence source, confidence, and verification state so a heuristic cannot silently become a confirmed vulnerability.

## Delivery milestones

1. **Foundation:** CLI, installer, detection, core types, policy, safe traversal, built-in rules, reports, and tests.
2. **Dependency intelligence:** lockfile resolution, OSV batching/cache, native audit adapters, license inventory, and SBOMs.
3. **Tool adapters:** structured integrations for the supported external scanners, with honest partial-coverage reporting.
4. **Specialized audits:** AI/MCP/skills, infrastructure, supply chain, and additional language rules.
5. **Safe fixes:** proposed diffs, approval gates, regression tests, and scanner-backed verification.
6. **Release hardening:** cross-platform CI, benchmark publication, self-audit, package-name ownership, trusted publishing, and owner-approved release.

The live status is maintained in [IMPLEMENTATION_CHECKLIST.md](docs/IMPLEMENTATION_CHECKLIST.md).

The release gates and adoption work are tracked in [RELEASE_PLAN.md](docs/RELEASE_PLAN.md). A stable release is defined by verified exit criteria, not by a calendar date or an unmeasured popularity target.
