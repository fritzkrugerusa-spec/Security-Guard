import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { findingId, stableHash } from "../../security-core/src/hash.js";
import type { Finding, SkippedPath } from "../../security-core/src/types.js";
import { builtinRules } from "./builtin.js";
import type { SecurityRule } from "./schema.js";

const extensions: Record<string, string> = {
  ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript", ".mjs": "JavaScript", ".cjs": "JavaScript",
  ".py": "Python", ".java": "Java", ".php": "PHP", ".rb": "Ruby", ".go": "Go"
};

function redactedLine(value: string): string {
  return value
    .trim()
    .slice(0, 240)
    .replace(/((?:password|passwd|secret|token|api[_-]?key|private[_-]?key)["']?\s*[:=]\s*)["']?[^\s,;}]+/gi, "$1[REDACTED]")
    .replace(/([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)[^@\s/]+@/gi, "$1[REDACTED]@");
}

function applies(rule: SecurityRule, file: string): boolean {
  if (rule.filePatterns?.some((pattern) => pattern.test(file))) return true;
  const language = extensions[path.extname(file).toLowerCase()];
  return language !== undefined && rule.languages.includes(language);
}

export async function runRules(root: string, files: string[], maxFileBytes: number, categories?: string[]): Promise<{ findings: Finding[]; skipped: SkippedPath[] }> {
  const findings: Finding[] = [];
  const skipped: SkippedPath[] = [];
  const rules = categories ? builtinRules.filter((rule) => categories.includes(rule.category)) : builtinRules;
  for (const file of files) {
    const relevant = rules.filter((rule) => applies(rule, file));
    if (relevant.length === 0) continue;
    const absolute = path.join(root, file);
    const fileStat = await stat(absolute);
    if (fileStat.size > maxFileBytes) {
      skipped.push({ path: file, reason: `file exceeds ${maxFileBytes} byte limit` });
      continue;
    }
    if (fileStat.size === 0) continue;
    const content = await readFile(absolute, "utf8");
    if (content.includes("\0")) {
      skipped.push({ path: file, reason: "binary content" });
      continue;
    }
    for (const rule of relevant) {
      const flags = rule.pattern.flags.replace("g", "");
      const pattern = new RegExp(rule.pattern.source, flags);
      const match = pattern.exec(content);
      if (!match || match.index === undefined) continue;
      const line = content.slice(0, match.index).split("\n").length;
      const rawEvidence = match[0].split("\n")[0] ?? rule.evidence;
      const evidence = `${rule.evidence} Evidence: ${redactedLine(rawEvidence)}`;
      const fingerprint = stableHash(`${rule.id}\0${file}\0${line}\0${rawEvidence.trim()}`);
      findings.push({
        id: findingId(rule.id, file, line, rawEvidence.trim()), ruleId: rule.id, title: rule.title,
        severity: rule.severity, confidence: rule.confidence, state: rule.state,
        ...(rule.cwe ? { cwe: rule.cwe } : {}), ...(rule.owasp ? { owasp: rule.owasp } : {}),
        component: file, location: { path: file, line }, evidence, risk: rule.risk,
        remediation: rule.remediation, verification: "not-verified", source: `builtin-rule@${rule.version}`, fingerprint
      });
    }
  }
  return { findings, skipped };
}
