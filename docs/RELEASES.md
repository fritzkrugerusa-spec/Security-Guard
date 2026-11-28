# Releases

Security Guard uses semantic versioning. `0.x` may change interfaces; `1.0.0` requires all stable acceptance criteria to be verified.

Release preparation:

1. Run `npm ci --ignore-scripts`, `npm run check`, and `npm run pack:check` on Linux, macOS, and Windows.
2. Install the generated tarball in clean projects and test `npx`, global installation, Agent Skill resources, offline scans, and CLI exits.
3. Run `npm run release:check-name` and separately confirm the publisher controls the exact npm scope.
4. Review dependency licenses, action SHAs, changelog, privacy behavior, threat model, and security advisories.
5. Use npm trusted publishing with provenance and protected GitHub environments when configured.
6. Obtain explicit repository-owner approval. This project never publishes automatically from an unapproved branch or local development task.

GitHub release notes must list real changes, migrations, known limitations, checks performed, and artifact checksums. Do not invent adoption, downloads, contributors, or benchmark results.
