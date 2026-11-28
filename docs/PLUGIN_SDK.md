# Plugin SDK guide

The `ScannerPlugin` interface is versioned as `1.0.0`. A plugin declares a kebab-case ID, display name, exact executable, license, and the `external-executable` trust boundary. Security Guard rejects executable strings containing shell syntax.

Third-party executable plugins are not sandboxed merely because they use this interface. Installation and execution require explicit user approval. A safe adapter must:

1. Detect the executable and version.
2. Use a fixed command and argument array with `shell: false`.
3. Pass a minimal environment; never forward credentials by default.
4. Set time and output limits and terminate stalled processes.
5. Prefer structured output and validate its shape.
6. Redact secrets before findings, logs, or AI context.
7. Distinguish tool failure, unavailable coverage, clean output, and findings.
8. Document upstream license and whether rules/databases have separate licenses.

See `packages/scanner-adapters/src/external.ts` for examples. Detection-only descriptors are intentionally marked as such and may not claim scan coverage.
