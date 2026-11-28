# Troubleshooting

## The skill is not discovered

Run `security-guard list` and `security-guard doctor`. Confirm the adapter uses a location verified in `docs/AGENT_COMPATIBILITY.md`, the file is exactly `SKILL.md`, and frontmatter is the first content. Gemini workspace skills additionally require a trusted workspace. Restart or reload the client after installation where its documentation requires it.

## Installation refuses to overwrite

Security Guard only replaces directories with its ownership manifest. Move or rename an unrelated directory yourself after reviewing it. For an owned but modified installation, inspect `security-guard list`; update creates a timestamped backup. Uninstall uses a recoverable rename and requires `--force` only after modified files are reviewed.

## A scanner is unavailable

`doctor` reports executable detection and versions. Security Guard never auto-installs external programs. Install the scanner from its official distribution, review its license, ensure it is on `PATH`, and rerun. Detection does not imply a structured result parser exists; such adapters report `skipped` honestly.

## Online checks fail

Rerun offline and inspect the `errors` and database freshness fields. Check DNS/proxy/TLS policy without disabling certificate verification. Do not treat a failed advisory request as a clean dependency result.

Node.js 24 can use standard proxy environment variables when started with `NODE_USE_ENV_PROXY=1`; some managed networks require this. Configure it in the invoking environment rather than adding proxy credentials to repository files or reports.

## Changed-file scan fails

`--changed` needs a Git checkout and a resolvable base. Supply `--base <revision>`. Failure to determine changes is an operational error, not an empty clean scan.

## Exit code 1 with a report

The scan completed and a finding met `failOn`. Exit code 2 means a policy/check failed. Exit code 3 means a command deliberately declined an unsupported workflow.
