# Good first issue candidates

These are scoped contribution candidates, not fabricated open issues. A maintainer should create and label them on the repository host when ownership is configured.

1. **Add `pyproject.toml` framework detection.** Detect Django, Flask, FastAPI, Poetry, and uv from validated TOML data; add malformed and monorepo tests. No scanner execution.
2. **Add a structured govulncheck adapter.** Parse the documented streaming JSON protocol without executing the target project, map module/package/call findings conservatively, and test missing executable, crash, malformed records, network denial, and output limits.
3. **Add SPDX license-expression validation.** Preserve unknown expressions, never infer a package's license from popularity or metadata absence, and test dual licenses.
4. **Improve Docker final-stage user rule.** Replace the current whole-file heuristic with a small multi-stage parser and secure/vulnerable fixtures.
5. **Add a Windows installer path test.** Exercise separators, drive roots, atomic rename behavior, unowned destinations, and modified-file recovery on Windows CI.

Each issue should link to the relevant guide, define acceptance tests, and remain independently mergeable.
