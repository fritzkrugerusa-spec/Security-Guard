# Finding model

Every finding needs a stable ID, title, severity, confidence, CWE when known, affected component, location, redacted evidence, risk, remediation, verification state, and source.

- **Confirmed:** direct deterministic evidence satisfies the rule, or an authoritative advisory matches an exact resolved version.
- **Potential:** a risky construct is present but exploitability depends on data flow, configuration, or reachability not established by the check.
- **Unverified hypothesis:** a review lead without sufficient deterministic evidence. Do not fail CI on these by default.

Severity estimates impact if the condition is exploitable. Confidence estimates whether the evidence establishes the condition. Never invent CVEs, scores, affected ranges, or fixes.
