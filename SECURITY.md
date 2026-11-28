# Security policy

## Supported versions

Until `1.0.0`, only the latest development release receives security fixes.

## Report a vulnerability

Use the repository host's private security advisory mechanism. If that is unavailable, contact the repository owner through a private channel listed in the repository profile. Do not open a public issue with exploit details, credentials, private paths, or confidential scan output.

Include the affected version, platform, minimal reproduction, impact, and whether the issue can escape the authorized scan root, execute project code, disclose secrets, or bypass an approval boundary. Redact all real credentials.

Maintainers will acknowledge a complete report, reproduce it in isolation, coordinate a fix and advisory, and credit reporters who request attribution. No response-time guarantee is made before a staffed maintainer team exists.

## Scanner safety

Security Guard analyzes defensive test fixtures. Do not use it to validate stolen credentials, probe systems without authorization, or run untrusted third-party scanner plugins. The project never requests real secrets for testing.
