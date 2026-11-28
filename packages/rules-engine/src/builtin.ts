import type { SecurityRule } from "./schema.js";

export const builtinRules: SecurityRule[] = [
  {
    id: "SG-INJECTION-001", version: 1, title: "Possible SQL query construction from dynamic input", severity: "high", confidence: "medium", state: "potential", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java", "PHP"], cwe: "CWE-89", owasp: ["A03:2021"],
    pattern: /(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|[^\n]*(?:\+|\.format\(|f["']))/i,
    evidence: "A database query API appears to receive dynamically constructed text.", risk: "Attacker-controlled input may alter query structure and access or modify data.", remediation: "Use parameterized queries or the framework query builder, then test with hostile metacharacters."
  },
  {
    id: "SG-INJECTION-002", version: 1, title: "Possible operating-system command injection", severity: "critical", confidence: "medium", state: "potential", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java", "PHP", "Ruby"], cwe: "CWE-78", owasp: ["A03:2021"],
    pattern: /(?:exec|system|popen|Runtime\.getRuntime\(\)\.exec|child_process\.(?:exec|execSync))\s*\([^\n]*(?:\+|\$\{|\.format\(|%s)/,
    evidence: "A shell-capable API appears to receive dynamically constructed command text.", risk: "Untrusted data may be interpreted as shell syntax and execute arbitrary commands.", remediation: "Avoid a shell; call a fixed executable with a validated argument array and least privilege."
  },
  {
    id: "SG-XSS-001", version: 1, title: "Potential unsafe HTML injection", severity: "high", confidence: "medium", state: "potential", category: "code", languages: ["JavaScript", "TypeScript"], cwe: "CWE-79", owasp: ["A03:2021"],
    pattern: /(?:innerHTML\s*=|dangerouslySetInnerHTML|\.html\s*\()[^\n]*/,
    evidence: "Code uses an API that can insert raw HTML.", risk: "Untrusted markup can execute script in a user's browser.", remediation: "Render text through framework escaping or sanitize with a reviewed allowlist sanitizer at the trust boundary."
  },
  {
    id: "SG-PATH-001", version: 1, title: "Potential path traversal", severity: "high", confidence: "low", state: "potential", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java", "PHP", "Go"], cwe: "CWE-22", owasp: ["A01:2021"],
    pattern: /(?:readFile|writeFile|open|sendFile|FileInputStream|os\.Open)\s*\([^\n]*\b(?:req\.|request\.|params(?:\[|\.)|query(?:\[|\.)|argv(?:\[|\.)|input(?:Path|File|\[|\.))/i,
    evidence: "A filesystem API may receive a request-derived path.", risk: "An attacker may escape the intended directory and access unauthorized files.", remediation: "Resolve against a fixed root, reject absolute and parent paths, and verify the canonical result remains inside the root."
  },
  {
    id: "SG-CRYPTO-001", version: 1, title: "Weak cryptographic hash", severity: "medium", confidence: "high", state: "confirmed", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java", "Go"], cwe: "CWE-328", owasp: ["A02:2021"],
    pattern: /(?:createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["'])/i,
    evidence: "Code explicitly selects MD5 or SHA-1.", risk: "Collision weaknesses make these hashes unsuitable for security-sensitive integrity or signatures.", remediation: "Use a modern construction appropriate to the purpose (for example SHA-256 for integrity or Argon2id/scrypt for passwords)."
  },
  {
    id: "SG-RANDOM-001", version: 1, title: "Non-cryptographic randomness in a security-sensitive context", severity: "medium", confidence: "low", state: "potential", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java"], cwe: "CWE-338", owasp: ["A02:2021"],
    pattern: /(?:Math\.random\(\)|random\.random\(\)).*(?:token|secret|nonce|session|password)|(?:token|secret|nonce|session|password).*?(?:Math\.random\(\)|random\.random\(\))/i,
    evidence: "A non-cryptographic PRNG appears near a security-sensitive value.", risk: "Predictable values can enable token guessing or session compromise.", remediation: "Use the platform cryptographic random API and sufficient entropy."
  },
  {
    id: "SG-TLS-001", version: 1, title: "TLS certificate verification disabled", severity: "high", confidence: "high", state: "confirmed", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Go", "Java"], cwe: "CWE-295", owasp: ["A02:2021"],
    pattern: /(?:rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0)/,
    evidence: "TLS peer verification is explicitly disabled.", risk: "A network attacker can impersonate the remote service.", remediation: "Enable certificate and hostname verification; configure a narrowly scoped trusted CA if necessary."
  },
  {
    id: "SG-CORS-001", version: 1, title: "Broad CORS policy with credentials", severity: "high", confidence: "medium", state: "potential", category: "code", languages: ["JavaScript", "TypeScript", "Python", "Java"], cwe: "CWE-942", owasp: ["A05:2021"],
    pattern: /(?:origin\s*:\s*["']\*["'][^\n]*(?:credentials\s*:\s*true)|Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*["'])/i,
    evidence: "The CORS policy appears to allow every origin.", risk: "Cross-origin sites may read sensitive responses when other controls are weak or misconfigured.", remediation: "Allow only required origins and never combine wildcard origins with credentialed access."
  },
  {
    id: "SG-INFRA-001", version: 1, title: "Privileged container enabled", severity: "high", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-250", owasp: ["A05:2021"], filePatterns: [/\.ya?ml$/i],
    pattern: /privileged\s*:\s*true/i,
    evidence: "Container configuration enables privileged mode.", risk: "Container compromise can provide broad host access.", remediation: "Remove privileged mode and grant only the specific capabilities and devices required."
  },
  {
    id: "SG-DOCKER-001", version: 1, title: "Container runs as root by default", severity: "medium", confidence: "medium", state: "potential", category: "infra", languages: [], cwe: "CWE-250", filePatterns: [/(^|\/)Dockerfile(?:\.|$)/],
    pattern: /^FROM\s+[^\n]+(?:\n(?!USER\s+(?!root\b|0\b)).*)*$/ims,
    evidence: "Dockerfile has no clear non-root USER instruction.", risk: "A process compromise may have unnecessary container and mounted-resource privileges.", remediation: "Create and select a dedicated non-root user in the final image stage."
  },
  {
    id: "SG-DOCKER-002", version: 1, title: "Downloaded content is piped directly to a shell", severity: "high", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-494", owasp: ["A08:2021"], filePatterns: [/(^|\/)Dockerfile(?:\.|$)/],
    pattern: /^RUN\s+[^\n]*(?:curl|wget)\b[^\n]*\|\s*(?:ba|z|k)?sh\b/im,
    evidence: "A Docker build downloads remote content and executes it without a separate integrity check.", risk: "A compromised transport endpoint or mutable artifact can execute code during the build.", remediation: "Download a pinned artifact separately, verify its cryptographic digest or signature, and only then execute or extract it."
  },
  {
    id: "SG-DOCKER-003", version: 1, title: "Remote URL used by Docker ADD", severity: "medium", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-494", owasp: ["A08:2021"], filePatterns: [/(^|\/)Dockerfile(?:\.|$)/],
    pattern: /^ADD\s+(?:--[^\s]+\s+)*https?:\/\/\S+/im,
    evidence: "Docker ADD retrieves a remote resource without an explicit integrity verification step.", risk: "Mutable or compromised remote content can silently change the image build.", remediation: "Use a separate download step with a pinned digest or verified signature before copying the artifact into the image."
  },
  {
    id: "SG-K8S-001", version: 1, title: "Kubernetes workload shares a host namespace", severity: "high", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-250", owasp: ["A05:2021"], filePatterns: [/\.ya?ml$/i],
    pattern: /^\s*host(?:Network|PID|IPC)\s*:\s*true\s*(?:#.*)?$/im,
    evidence: "The workload explicitly shares a host network, process, or IPC namespace.", risk: "A compromised workload gains additional visibility into or influence over the node.", remediation: "Disable host namespace sharing unless a documented operational requirement exists, then isolate the workload and apply compensating controls."
  },
  {
    id: "SG-K8S-002", version: 1, title: "Container may escalate privileges", severity: "high", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-250", owasp: ["A05:2021"], filePatterns: [/\.ya?ml$/i],
    pattern: /^\s*allowPrivilegeEscalation\s*:\s*true\s*(?:#.*)?$/im,
    evidence: "The container security context explicitly allows privilege escalation.", risk: "A compromised process may obtain more privileges through setuid binaries or related mechanisms.", remediation: "Set allowPrivilegeEscalation to false and remove unnecessary Linux capabilities."
  },
  {
    id: "SG-K8S-003", version: 1, title: "Kubernetes workload mounts a host path", severity: "high", confidence: "medium", state: "potential", category: "infra", languages: [], cwe: "CWE-250", owasp: ["A05:2021"], filePatterns: [/\.ya?ml$/i],
    pattern: /^\s*hostPath\s*:\s*(?:#.*)?$/im,
    evidence: "The workload declares a hostPath volume.", risk: "A container may read or modify sensitive node files outside its normal isolation boundary.", remediation: "Use a managed volume type. If hostPath is unavoidable, restrict it to a narrow read-only path and constrain the workload with admission policy."
  },
  {
    id: "SG-TERRAFORM-001", version: 1, title: "Infrastructure rule allows traffic from every IPv4 address", severity: "high", confidence: "medium", state: "potential", category: "infra", languages: [], cwe: "CWE-284", owasp: ["A01:2021"], filePatterns: [/\.tf$/i],
    pattern: /(?:cidr_blocks|source_ranges|source_address_prefix)\s*=\s*(?:\[[^\]]*)?["']0\.0\.0\.0\/0["']/i,
    evidence: "A network rule includes the public IPv4 CIDR 0.0.0.0/0.", risk: "A service may be reachable from the entire internet, increasing attack surface and exposure risk.", remediation: "Restrict the source range to required networks and verify the affected ports and protocol before deployment."
  },
  {
    id: "SG-CI-001", version: 1, title: "GitHub Actions workflow grants write-all permission", severity: "high", confidence: "high", state: "confirmed", category: "infra", languages: [], cwe: "CWE-250", owasp: ["A05:2021"], filePatterns: [/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i],
    pattern: /^\s*permissions\s*:\s*write-all\s*(?:#.*)?$/im,
    evidence: "The workflow grants write access to every available GITHUB_TOKEN permission.", risk: "Compromised workflow code can alter repository resources beyond what the job requires.", remediation: "Set top-level permissions to read-only or none and grant only the minimum named write permissions to the job that needs them."
  },
  {
    id: "SG-CI-002", version: 1, title: "GitHub Action reference is mutable", severity: "medium", confidence: "high", state: "potential", category: "infra", languages: [], cwe: "CWE-829", owasp: ["A08:2021"], filePatterns: [/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i],
    pattern: /^\s*-?\s*uses\s*:\s*[^\s#]+@(?:main|master|develop|dev|HEAD)\s*(?:#.*)?$/im,
    evidence: "The workflow references an action by a mutable branch instead of an immutable commit.", risk: "A changed or compromised upstream branch can execute new code in the workflow.", remediation: "Pin third-party actions to a reviewed full commit SHA and use dependency automation to propose updates."
  },
  {
    id: "SG-CI-003", version: 1, title: "Untrusted GitHub event data is interpolated into a shell command", severity: "critical", confidence: "medium", state: "potential", category: "infra", languages: [], cwe: "CWE-78", owasp: ["A03:2021"], filePatterns: [/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i],
    pattern: /^\s*-?\s*run\s*:\s*[^\n]*\$\{\{\s*github\.event\.(?:issue|pull_request|discussion|comment|review|head_commit)[^}]*\}\}/im,
    evidence: "A run step directly interpolates event-controlled metadata into shell text.", risk: "An attacker may inject shell syntax through pull request, issue, commit, review, or discussion metadata.", remediation: "Pass the expression through an environment variable and process it as quoted data, or avoid invoking a shell."
  },
  {
    id: "SG-AI-001", version: 1, title: "MCP server uses unpinned remote package execution", severity: "medium", confidence: "medium", state: "potential", category: "mcp", languages: [], cwe: "CWE-829", filePatterns: [/(^|\/)(?:\.mcp\.json|mcp[^/]*\.json)$/i],
    pattern: /["'](?:npx|uvx)["'][\s\S]{0,300}["'](?:-y|--yes)["']/i,
    evidence: "MCP configuration allows a package runner to fetch and execute without an interactive review.", risk: "A mutable or compromised package can execute with the agent's local permissions.", remediation: "Pin an reviewed version and integrity where supported, install explicitly, and restrict the server's environment and filesystem permissions."
  },
  {
    id: "SG-AI-002", version: 1, title: "MCP server executes through a command shell", severity: "high", confidence: "high", state: "potential", category: "mcp", languages: [], cwe: "CWE-78", owasp: ["A03:2021"], filePatterns: [/(^|\/)(?:\.mcp\.json|mcp[^/]*\.json)$/i],
    pattern: /["']command["']\s*:\s*["'](?:ba|z|k)?sh["'][\s\S]{0,240}["'](?:-c|-lc)["']|["']command["']\s*:\s*["'](?:cmd|powershell|pwsh)(?:\.exe)?["']/i,
    evidence: "The MCP server command delegates execution to a general-purpose shell.", risk: "Arguments or environment values that cross a trust boundary may be interpreted as executable shell syntax.", remediation: "Invoke a fixed executable directly with a static argument array and tightly restrict the server's environment and filesystem access."
  },
  {
    id: "SG-AI-003", version: 1, title: "MCP configuration contains an inline credential-like value", severity: "high", confidence: "medium", state: "potential", category: "mcp", languages: [], cwe: "CWE-798", owasp: ["A07:2021"], filePatterns: [/(^|\/)(?:\.mcp\.json|mcp[^/]*\.json)$/i],
    pattern: /["'](?:password|passwd|secret|token|api[_-]?key|private[_-]?key)["']\s*:\s*["'](?!\$\{|\$[A-Z_]|<|\{\{)[^"'\s]{8,}["']/i,
    evidence: "An MCP configuration appears to embed a credential rather than reference a protected environment source.", risk: "The credential can leak through source control, logs, backups, or agent context.", remediation: "Revoke or rotate the value if real, remove it from the file and history, and reference a secret manager or narrowly scoped environment variable."
  },
  {
    id: "SG-SKILL-001", version: 1, title: "Agent Skill pre-approves shell execution", severity: "medium", confidence: "high", state: "confirmed", category: "skills", languages: [], cwe: "CWE-250", filePatterns: [/(^|\/)SKILL\.md$/],
    pattern: /^allowed-tools\s*:[^\n]*(?:shell|bash|\*)/im,
    evidence: "Skill frontmatter pre-approves shell-capable tools.", risk: "Untrusted or injected skill instructions may execute commands without a per-command approval step.", remediation: "Remove broad pre-approval or narrow it to reviewed, non-shell tools; review all bundled scripts."
  }
];
