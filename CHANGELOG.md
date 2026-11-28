# Changelog

All notable changes follow [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and semantic versioning.

## [Unreleased]

### Added

- Initial local-first CLI, canonical Agent Skill, verified agent adapters, project detection, built-in rules, redacted secret scanning, resolved dependency extraction, opt-in OSV checks, policy gates, structured reports, SBOMs, safe installation, tests, and documentation.
- Structured adapters for Semgrep, Gitleaks, TruffleHog, OSV-Scanner, Trivy, Bandit, pip-audit, npm audit, cargo-audit, Checkov, Grype, Hadolint, and ShellCheck.
- Redaction-safe Gitleaks directory and Git-history scanning.
- Initial Kubernetes, Terraform, GitHub Actions, Docker build, and MCP command/credential rules.
- Explicit file/category scope and detailed skipped-check coverage in reports.
- Public, side-effect-free package exports for the Plugin SDK, finding types, and rule schema; npm artifacts now include documentation linked by the README.

### Known limitations

- The npm scope owner is not confirmed and nothing has been published.
- govulncheck and Syft remain detection-only; their executable availability is reported without claiming scan coverage.
- Built-in source rules are syntax-oriented and do not replace language-specific data-flow or memory-safety analyzers.
- External adapters have parser fixtures but still require a maintained real-binary/version compatibility matrix before `1.0.0`.
