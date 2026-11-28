# Security Guard

**Build fast. Ship securely.**

[![License: MIT](https://img.shields.io/badge/license-MIT-0f766e.svg)](LICENSE)
[![Node.js 20+](https://img.shields.io/badge/node-%3E%3D20-339933.svg?logo=node.js&logoColor=white)](package.json)
[![TypeScript: strict](https://img.shields.io/badge/TypeScript-strict-3178c6.svg?logo=typescript&logoColor=white)](tsconfig.json)
[![Local first](https://img.shields.io/badge/security-local--first-111827.svg)](docs/PRIVACY.md)
[![Telemetry: none](https://img.shields.io/badge/telemetry-none-7c3aed.svg)](docs/PRIVACY.md)

Security Guard is an MIT-licensed, local-first security toolkit and Agent Skill for software projects. It combines deterministic source/configuration rules, redacted secret scanning, resolved dependency inventory, optional OSV lookups, safe external-scanner adapters, policy gates, SBOMs, and reproducible reports in a standalone TypeScript CLI.

```sh
npx skills add OWNER/security-guard --skill security-guard
```

One repository, two useful surfaces: agents get a concise, progressive-disclosure security skill; developers and CI get deterministic checks that work without an AI agent. No account, source upload, hidden telemetry, or paid API is required.

> Project status: `0.1.0` development release. The CLI and tests work from source and from a packed npm tarball. The proposed npm name `@security-guard/security-guard` returned 404 on 2026-11-28, but the project does not yet have verified ownership of that scope and has not been published.

## Why Security Guard

- **Designed for agentic development.** Audits MCP servers, Agent Skills, tool permissions, untrusted instructions, and autonomous-action boundaries alongside application code.
- **Evidence before confidence.** Findings distinguish confirmed, potential, and unverified states and include CWE/OWASP context, redacted evidence, remediation, and verification status.
- **Local by default.** Online metadata checks require explicit authorization; source code and discovered credentials are not uploaded by the built-in client.
- **Useful without an agent.** The CLI produces terminal, JSON, Markdown, HTML, SARIF, CycloneDX, and SPDX output with predictable CI exit codes.
- **Built to compose.** Optional scanners are detected rather than silently installed, and contributors can add rules and adapters through versioned interfaces.

## What works today

- Read-only `quick`, `standard`, `deep`, `offline`, `online`, and changed-file scans.
- Bounded traversal that skips symbolic links and never leaves the canonical scan root.
- Redacted secret findings with stable fingerprints; raw values are not retained in results.
- Security rules for injection indicators, XSS sinks, path traversal, weak cryptography/randomness, TLS/CORS, Docker builds, Kubernetes privilege boundaries, Terraform public ingress, GitHub Actions permissions/injection, MCP execution/credentials, and skill shell approvals.
- Exact dependency versions from npm, pip requirements, Cargo, Go, Composer, and NuGet lock data.
- Explicitly authorized OSV batch lookups that send package ecosystem/name/version—not source code.
- Detection for Semgrep, Gitleaks, TruffleHog, OSV-Scanner, Trivy, Bandit, pip-audit, npm audit, cargo-audit, govulncheck, Checkov, Syft, Grype, Hadolint, and ShellCheck. Structured finding imports are implemented for every listed scanner except detection-only govulncheck and Syft adapters. Gitleaks supports fully redacted directory and Git-history reports.
- Terminal, JSON, Markdown, escaped HTML, SARIF 2.1.0, CycloneDX 1.5, and SPDX 2.3 output.
- Repository policy, severity thresholds, exclusions, reasoned/expiring suppressions, CI mode, safe Agent Skill installation, and evidence-based verification.

## Install

### Agent Skill — recommended

After this repository is public, replace `OWNER` with its GitHub owner:

```sh
# Interactive agent selection
npx skills add OWNER/security-guard --skill security-guard

# Codex project install
npx skills add OWNER/security-guard --skill security-guard -a codex -y

# Claude Code global install
npx skills add OWNER/security-guard --skill security-guard -a claude-code -g -y

# Inspect before installing
npx skills add OWNER/security-guard --list
```

The canonical skill lives at [`skills/security-guard/SKILL.md`](skills/security-guard/SKILL.md). These commands follow the official [`skills add` repository format](https://github.com/vercel-labs/skills/blob/main/docs/commands.md).

### CLI from source

Until an owner approves the first npm publication:

```sh
npm ci --ignore-scripts
npm run check
node dist/packages/cli/src/bin.js --help
```

After npm publication, the additional intended commands are:

```sh
npx @OWNER/security-guard install
npm install -g @OWNER/security-guard
security-guard install --agent codex
security-guard install --agent claude-code
security-guard install --all
```

`OWNER` is deliberately not fabricated. Replace it only after repository and npm-scope ownership are confirmed. See [GITHUB_SETUP.md](docs/GITHUB_SETUP.md) for the exact pre-upload checklist and [QUICKSTART.md](QUICKSTART.md) for tarball testing.

## Use

```sh
security-guard scan --profile standard
security-guard secrets --format json --output security-guard-report.json
security-guard deps --online
security-guard infra
security-guard mcp
security-guard skills
security-guard history --format sarif --output history.sarif
security-guard ci --format sarif --output security-guard.sarif
security-guard sbom --format cyclonedx --output sbom.cdx.json
security-guard baseline --root . --output security-guard-baseline.json --reason "Reviewed legacy findings"
security-guard ci --baseline security-guard-baseline.json
```

Online checks are opt-in. A scan does not run the target application, install scanners, start MCP servers, execute package lifecycle scripts, validate credentials, or upload source code.

### Demonstration output

This is the CLI's real terminal format for a fixture that disables TLS verification (timestamps and temporary paths omitted):

```text
Security Guard — 1 finding(s)
Scope: /tmp/security-guard-demo
Profile: offline (offline)

[HIGH] SG-… TLS certificate verification disabled
  client.ts:1 · high confidence · confirmed · CWE-295
  TLS peer verification is explicitly disabled. Evidence: rejectUnauthorized: false
  Fix: Enable certificate and hostname verification; configure a narrowly scoped trusted CA if necessary.

Scanners: builtin=completed, osv-cache=skipped
Skipped: 0; errors: 0
No security tool can guarantee that an application is secure.
```

## Policy

Copy [`skills/security-guard/assets/security-guard.example.yml`](skills/security-guard/assets/security-guard.example.yml) to `security-guard.yml`. Suppressions require a reason and may expire:

```yaml
version: 1
profile: standard
failOn: high
online: false
exclude: ["generated/**"]
scanners: ["builtin"]
suppressions:
  - fingerprint: "reviewed-fingerprint"
    reason: "Test fixture; cannot reach production"
    expires: "2027-01-31"
```

Exit codes are `0` for a completed scan below threshold, `1` when findings meet the threshold, `2` for operational/policy errors, and `3` for a deliberately unsupported workflow.

## Agent Skill compatibility

The canonical skill is [`skills/security-guard/SKILL.md`](skills/security-guard/SKILL.md) and follows the open [Agent Skills specification](https://agentskills.io/specification). Verified locations and evidence are in [docs/AGENT_COMPATIBILITY.md](docs/AGENT_COMPATIBILITY.md). No Windsurf compatibility claim is made because a current official Agent Skills location was not verified.

## Architecture and boundaries

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md), and [docs/PRIVACY.md](docs/PRIVACY.md). The implementation checklist distinguishes completed functionality from roadmap items in [docs/IMPLEMENTATION_CHECKLIST.md](docs/IMPLEMENTATION_CHECKLIST.md); measurable gates to `1.0.0` and the adoption plan are in [docs/RELEASE_PLAN.md](docs/RELEASE_PLAN.md).

## Contributing and security

Rules and scanner adapters are independently testable. Start with [CONTRIBUTING.md](CONTRIBUTING.md), [docs/RULES.md](docs/RULES.md), and [docs/PLUGIN_SDK.md](docs/PLUGIN_SDK.md). Report vulnerabilities according to [SECURITY.md](SECURITY.md), not a public issue.

License: [MIT](LICENSE).

Library consumers can import the versioned contributor surfaces from `@security-guard/security-guard/plugin-sdk`, `@security-guard/security-guard/types`, and `@security-guard/security-guard/rules`. These exports do not load or execute external scanners.

## Launching the project

Maintainers can use the honest, ready-to-edit GitHub Release, Reddit, Show HN, and community announcement copy in [docs/LAUNCH_KIT.md](docs/LAUNCH_KIT.md). It intentionally contains no invented users, stars, benchmark numbers, compatibility claims, or security guarantees.
