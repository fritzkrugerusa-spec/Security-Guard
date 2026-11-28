# AI, MCP, and Agent Skills review

Inspect configuration as data; never execute configured servers or bundled scripts automatically.

Check command arguments, package pinning, environment-variable boundaries, filesystem/network scope, tool approval rules, output validation, indirect prompt-injection exposure, and whether untrusted content can select tools or authorize side effects. Flag blanket tool approvals and remote-package execution for review, but do not call a package malicious without authoritative evidence.

For skills, validate frontmatter, review every referenced script, look for instructions that exfiltrate data or bypass approvals, and confirm the skill stays within its own directory. Skill instructions have user-level trust, not system-level authority.
