# Privacy

Security Guard has no telemetry. It does not require an account, registration, paid API, or centralized service.

Offline is the default. Local scans read files within the authorized root, skip symbolic links, and write only an explicitly requested report or an approved Agent Skill installation. Reports may contain filenames, line numbers, dependency names, and security findings; treat them as confidential. Secret evidence is redacted and represented by a truncated stable SHA-256 fingerprint.

`--online` authorizes sending dependency ecosystem, package name, and exact resolved version to OSV and permits explicitly selected scanners documented as online. Source code and discovered secret values are not sent by the built-in OSV client. Successful OSV responses are cached under the ignored `.security-guard/cache/` directory for offline use; reports identify cache age and flag data older than seven days. External scanners have their own privacy behavior; review their documentation before enabling them.

No discovered credential is tested against its issuer. Git history is not read by the built-in scanner in `0.1.0`. Do not commit private paths, raw reports, or suppressions that reveal confidential architecture to a public repository.
