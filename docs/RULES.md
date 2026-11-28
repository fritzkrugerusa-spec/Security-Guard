# Rules development guide

Rules implement `SecurityRule` in `packages/rules-engine/src/schema.ts`. Each rule needs a unique `SG-CATEGORY-000` ID, positive schema version, severity, confidence, finding state, category, applicable languages/files, evidence statement, risk, remediation, and a test fixture.

Use `confirmed` only when the matched configuration directly establishes the unsafe behavior. Use `potential` when reachability, data flow, framework behavior, or attacker control remains unknown. Regex-backed source rules should normally be potential; prefer a structured external analyzer for data-flow claims.

Every contribution needs:

- a minimal vulnerable case;
- a secure near-neighbor that must not match;
- malformed and oversized-input behavior where relevant;
- a specific CWE supported by evidence, not a broad guess;
- redacted evidence that cannot contain credentials or large source fragments;
- a verification command or regression-test strategy.

Run `npm test -- rules.test.ts` and `npm run typecheck`. The benchmark harness may measure changes, but do not publish precision/recall or coverage without a documented corpus, ground truth, version, hardware, exclusions, and raw results.
