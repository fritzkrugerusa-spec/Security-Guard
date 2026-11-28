import { severities, type Confidence, type FindingState, type Severity } from "../../security-core/src/types.js";

export interface SecurityRule {
  id: string;
  version: number;
  title: string;
  severity: Severity;
  confidence: Confidence;
  state: FindingState;
  category: string;
  languages: string[];
  cwe?: string;
  owasp?: string[];
  pattern: RegExp;
  filePatterns?: RegExp[];
  evidence: string;
  risk: string;
  remediation: string;
}

export function validateRule(rule: SecurityRule): string[] {
  const errors: string[] = [];
  if (!/^SG-[A-Z0-9]+-[0-9]{3}$/.test(rule.id)) errors.push("id must match SG-CATEGORY-000");
  if (!Number.isInteger(rule.version) || rule.version < 1) errors.push("version must be a positive integer");
  if (!rule.title.trim()) errors.push("title is required");
  if (!severities.includes(rule.severity)) errors.push("severity is invalid");
  if (!rule.evidence.trim() || !rule.risk.trim() || !rule.remediation.trim()) errors.push("evidence, risk, and remediation are required");
  return errors;
}
