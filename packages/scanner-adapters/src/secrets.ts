import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { findingId, stableHash } from "../../security-core/src/hash.js";
import type { Finding, SkippedPath } from "../../security-core/src/types.js";

interface SecretPattern {
  id: string;
  title: string;
  type: string;
  pattern: RegExp;
  severity: "critical" | "high";
}

const patterns: SecretPattern[] = [
  { id: "SG-SECRET-001", title: "Private key material", type: "private-key", severity: "critical", pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { id: "SG-SECRET-002", title: "AWS access key identifier", type: "aws-access-key", severity: "high", pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
  { id: "SG-SECRET-003", title: "GitHub access token", type: "github-token", severity: "critical", pattern: /\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g },
  { id: "SG-SECRET-004", title: "Slack token", type: "slack-token", severity: "critical", pattern: /\bxox[baprs]-[A-Za-z0-9-]{20,200}\b/g },
  { id: "SG-SECRET-005", title: "Database connection string with credentials", type: "database-url", severity: "critical", pattern: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?):\/\/[^\s:/]+:[^\s@/]+@[^\s"']+/gi },
  { id: "SG-SECRET-006", title: "High-entropy credential assignment", type: "generic-credential", severity: "high", pattern: /\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password)\b\s*[:=]\s*["']([A-Za-z0-9_./+=-]{20,})["']/gi }
];

const likelyText = /(?:^|\/)(?:\.env(?:\..+)?|[^/]+\.(?:[cm]?[jt]sx?|py|rb|php|java|go|rs|ya?ml|json|toml|ini|conf|config|properties|txt|md|pem|key))$/i;

export async function scanSecrets(root: string, files: string[], maxFileBytes: number): Promise<{ findings: Finding[]; skipped: SkippedPath[] }> {
  const findings: Finding[] = [];
  const skipped: SkippedPath[] = [];
  for (const file of files) {
    if (!likelyText.test(file)) continue;
    const absolute = path.join(root, file);
    const fileStat = await stat(absolute);
    if (fileStat.size > maxFileBytes) {
      skipped.push({ path: file, reason: `secret scan skipped file exceeding ${maxFileBytes} bytes` });
      continue;
    }
    const content = await readFile(absolute, "utf8");
    if (content.includes("\0")) continue;
    for (const definition of patterns) {
      const pattern = new RegExp(definition.pattern.source, definition.pattern.flags);
      for (const match of content.matchAll(pattern)) {
        if (match.index === undefined) continue;
        const secret = match[1] ?? match[0];
        if (/^(?:example|changeme|placeholder|your[_-])/i.test(secret)) continue;
        const line = content.slice(0, match.index).split("\n").length;
        const secretFingerprint = stableHash(`${definition.type}\0${secret}`, 16);
        const evidence = `[REDACTED ${definition.type}; fingerprint=${secretFingerprint}]`;
        findings.push({
          id: findingId(definition.id, file, line, secretFingerprint), ruleId: definition.id, title: definition.title,
          severity: definition.severity, confidence: definition.type === "generic-credential" ? "medium" : "high",
          state: definition.type === "generic-credential" ? "potential" : "confirmed", cwe: "CWE-798", owasp: ["A07:2021"],
          component: file, location: { path: file, line }, evidence,
          risk: "Anyone with access to this file or its history may be able to authenticate as the exposed principal.",
          remediation: "Remove the value, revoke or rotate it at the issuer, replace it with a secret-manager reference, and inspect version-control history.",
          verification: "not-verified", source: "builtin-secret-scanner@1", fingerprint: stableHash(`${definition.id}\0${file}\0${secretFingerprint}`)
        });
      }
    }
  }
  return { findings, skipped };
}
