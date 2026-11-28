# Secure coding review guide

Prioritize source-to-sink evidence for injection, XSS, SSRF, path traversal, unsafe deserialization, and authorization flaws. Confirm framework escaping and parameterization behavior from primary documentation. For authentication, sessions, JWT/OAuth, cryptography, CORS/TLS, uploads, logging, races, and resource limits, record the concrete unsafe behavior and its boundary.

Map to the most specific CWE supported by evidence and use OWASP categories as secondary taxonomy. A suspicious API name alone is generally a potential finding. Business-logic and authorization findings need an explicit asset, actor, expected invariant, and violating path.
