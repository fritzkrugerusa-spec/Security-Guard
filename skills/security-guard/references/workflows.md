# Workflows

## Repository review

Run `security-guard scan --profile standard`. Use `--format json` or `--format sarif` for automation. Use `--changed` only in a Git checkout; report when the changed-file set cannot be established.

Profiles:

- `quick`: secrets, high-signal local rules, and project detection.
- `standard`: all built-in local rules, dependency inventory, policies, and available configured scanners.
- `deep`: standard checks plus explicitly enabled external scanners and optional Git history scanning.
- `offline`: prohibit network access and report cache freshness.
- `online`: permit advisory queries for package identifiers and versions only.

## Focused checks

- `security-guard secrets`: credentials and private material; output is always redacted.
- `security-guard deps --online`: resolved dependencies plus authorized OSV queries.
- `security-guard infra`: containers, Kubernetes, Terraform, and CI configuration.
- `security-guard mcp` / `security-guard skills`: configuration and permission-boundary checks; never starts a server.
- `security-guard sbom --format cyclonedx`: deterministic inventory from resolved manifests.

## Remediation

Use `security-guard fix --dry-run <finding-id>` first. Review affected behavior and tests. Apply only with explicit approval. Then use `security-guard verify <finding-id>` or rerun the producing scanner. Record `proposed`, `applied`, `verified`, `failed`, or `partially-verified` accurately.
