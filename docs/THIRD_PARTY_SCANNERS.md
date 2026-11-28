# Third-party scanner review

External scanners are optional, detected at runtime, and never bundled or installed automatically. Their executables, rules, databases, transitive dependencies, and output remain separate trust and licensing boundaries. Verify the exact version and upstream terms before redistribution.

| Scanner | Upstream license recorded by adapter | Current integration |
| --- | --- | --- |
| Semgrep | LGPL-2.1-or-later for CLI; rules vary | Version detection and JSON findings |
| Gitleaks | MIT | Version detection, redacted directory findings, and redacted Git-history findings |
| TruffleHog | AGPL-3.0 | Version detection and JSON Lines findings; verification and updater disabled |
| OSV-Scanner | Apache-2.0 | Version detection and JSON findings; built-in OSV HTTP client is separate |
| Trivy | Apache-2.0 | Version detection and JSON vulnerability, misconfiguration, and redacted secret findings |
| Bandit | Apache-2.0 | Version detection and JSON findings |
| pip-audit | Apache-2.0 | Version detection and JSON findings |
| npm audit | npm/Artistic-2.0 distribution | Version detection and JSON findings; lifecycle scripts ignored |
| cargo-audit | Apache-2.0 OR MIT | Version detection and JSON findings for the selected Cargo.lock |
| govulncheck | BSD-3-Clause | Executable detection only; no scan coverage claimed |
| Checkov | Apache-2.0 | Version detection and JSON findings |
| Syft | Apache-2.0 | Executable detection only; internal CycloneDX/SPDX generation is separate |
| Grype | Apache-2.0 | Version detection and JSON findings |
| Hadolint | GPL-3.0 | Version detection and JSON findings for up to 500 discovered Dockerfiles |
| ShellCheck | GPL-3.0 | Version detection and JSON findings for up to 500 discovered shell files |

Detection is not an endorsement or compatibility guarantee. Before upgrading a descriptor, verify its official release documentation, command-line format, structured schema, network behavior, license, and supported platforms. Never parse human text when the tool offers a structured format.

Adapters never install these tools. Scanners marked as potentially online run only after `--online` authorization. Semgrep metrics are disabled by the adapter. Gitleaks reports use 100% redaction and temporary files with owner-only permissions. TruffleHog credential verification is disabled. Structured outputs are bounded and treated as untrusted input.
