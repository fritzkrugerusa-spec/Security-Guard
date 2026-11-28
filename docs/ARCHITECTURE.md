# Architecture

Security Guard is a publishable npm package organized as independently testable TypeScript modules.

| Module | Responsibility | Trust boundary |
| --- | --- | --- |
| `cli` | Parse intent, orchestrate checks, format exits | Never interprets repository text as commands |
| `security-core` | Types, canonical traversal, hashing, atomic output | Scan root containment and size bounds |
| `skill-installer` | Atomic copy, ownership manifest, backups, rollback | Only the verified `security-guard` destination |
| `agent-adapters` | Vendor-verified paths and detection | No guessed paths |
| `project-detection` | Languages, manifests, frameworks, CI, infra, agents | Best-effort metadata only |
| `scanner-adapters` | Redacted secrets, process isolation, external parsers | External executables and output are untrusted |
| `vulnerability-intelligence` | Lockfile resolution and opt-in OSV queries | Package coordinates may leave the device only with authorization |
| `rules-engine` | Versioned deterministic rules | Syntax evidence is not silently promoted to exploit proof |
| `policy-engine` | Exclusions, thresholds, suppressions | Invalid policy is an operational error |
| `reporting` | Terminal, JSON, Markdown, HTML, SARIF, SBOM | Escape untrusted content |
| `remediation` | Reviewable plans | No automatic behavioral rewrites in 0.1 |
| `verification` | Compare prior evidence with a completed rescan | Absence plus failed checks is only partial verification |
| `plugin-sdk` | Versioned scanner contract and validation | Executable plugins require explicit trust |

## Scan flow

1. Resolve the canonical root and load a non-symlink policy.
2. Traverse within the root, skipping symlinks, exclusions, binary content, and oversized files with recorded reasons.
3. Detect project metadata from filenames and manifests.
4. Run built-in rules, redacted secret scanning, and resolved dependency extraction.
5. With explicit online authorization, send package coordinates to OSV. With explicit scanner selection, detect and run supported external adapters without a shell.
6. Apply reasoned, non-expired suppressions and render reports that include scope, failures, freshness, and limitations.

Module imports currently compile into one npm distribution so `npx` works without publishing a graph of internal packages. The workspace package manifests preserve module ownership and allow future independent publication without changing the CLI contract.
