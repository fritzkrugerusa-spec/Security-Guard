# Threat model

## Assets

Source code, local credentials, environment variables, dependency metadata, security findings, developer files outside the repository, CI permissions, and trust in generated reports.

## Adversaries and untrusted inputs

A repository may be malicious. Filenames, symlinks, manifests, lockfiles, source, Agent Skills, MCP configuration, scanner output, advisory data, HTML content, policy files, plugin metadata, and package descriptions are all untrusted data. A compromised external scanner or npm dependency may execute with the invoking user's privileges.

## Security objectives

- Never leave the authorized scan root through traversal or symlink following.
- Never execute the project, lifecycle scripts, MCP servers, or repository-provided command strings by default.
- Never expose a complete discovered secret in output or AI context.
- Require explicit authorization before network disclosure of package coordinates.
- Never overwrite unrelated files; back up and roll back owned installations.
- Prevent shell injection by spawning fixed executables with argument arrays.
- Escape HTML and preserve uncertainty, failed checks, and stale/absent data.

## Current mitigations

Canonical-root traversal skips symlinks, default exclusions bound common generated trees, file sizes and process output are limited, external processes use a restricted environment and no shell, the installer validates target identity and ownership, reports redact secret matches, policies reject malformed suppressions, and online OSV access is opt-in.

## Residual risks

JavaScript dependencies run during Security Guard's own installation if consumers do not use a lockfile and safe package-manager policy. External scanner executables have local-user privileges. Regex rules can miss vulnerabilities or create false positives. A malicious file can consume parsing resources within configured limits. Stable unsalted secret fingerprints may permit confirmation guesses for a known candidate, so they must be treated as sensitive findings. OSV and scanner databases can be incomplete or stale. Windows filesystem semantics require continuous CI testing.

## Non-goals

Security Guard is not a sandbox, antivirus, exploit framework, credential validator, cloud control plane, or guarantee of security. It does not deploy fixes or modify infrastructure without separate explicit authorization.
