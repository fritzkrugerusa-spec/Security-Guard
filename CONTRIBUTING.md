# Contributing

Security Guard welcomes focused rules, parsers, scanner adapters, documentation, and platform fixes. Contributions must preserve local-first behavior, honest confidence labels, redaction, and default read-only operation.

1. Open an issue for a substantial rule or adapter so its evidence model and third-party license can be reviewed.
2. Create a focused change with tests for vulnerable, secure, malformed, and boundary cases.
3. Run `npm run check` and `npm run pack:check`.
4. Update the checklist and documentation only for functionality that actually works.

Never add live credentials, confidential findings, malware samples that execute, fabricated advisories, hardcoded success results, or tests that require a paid service. Test secrets must be assembled at runtime so they cannot be mistaken for leaked credentials. External process calls must use fixed executables and argument arrays without a shell.

See [docs/RULES.md](docs/RULES.md) and [docs/PLUGIN_SDK.md](docs/PLUGIN_SDK.md). Maintainers review evidence quality, false-positive impact, trust boundaries, licenses, performance, and cross-platform behavior. “Good first issue” candidates are labeled only after a maintainer has scoped an independently testable change.
