import { lstat, readFile } from "node:fs/promises";
import path from "node:path";
import { parse } from "yaml";
import { severities, type Finding, type Severity } from "../../security-core/src/types.js";

export interface Suppression {
  id?: string;
  fingerprint?: string;
  reason: string;
  expires?: string;
}

export interface SecurityPolicy {
  version: 1;
  profile: "quick" | "standard" | "deep" | "offline" | "online";
  failOn: Severity;
  online: boolean;
  exclude: string[];
  scanners: string[];
  suppressions: Suppression[];
}

export interface FindingBaseline {
  version: 1;
  createdAt: string;
  reason: string;
  fingerprints: string[];
}

export const defaultPolicy: SecurityPolicy = {
  version: 1,
  profile: "standard",
  failOn: "high",
  online: false,
  exclude: [],
  scanners: ["builtin"],
  suppressions: []
};

function stringArray(value: unknown, field: string, errors: string[]): string[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    errors.push(`${field} must be an array of strings`);
    return [];
  }
  return value as string[];
}

export async function loadPolicy(root: string, explicitPath?: string): Promise<{ policy: SecurityPolicy; path?: string; errors: string[] }> {
  const resolvedRoot = path.resolve(root);
  const candidate = explicitPath ? path.resolve(resolvedRoot, explicitPath) : path.join(resolvedRoot, "security-guard.yml");
  const errors: string[] = [];
  const relativeCandidate = path.relative(resolvedRoot, candidate);
  if (relativeCandidate.startsWith("..") || path.isAbsolute(relativeCandidate)) return { policy: defaultPolicy, errors: ["policy path must stay within the scan root"] };
  try {
    const stats = await lstat(candidate);
    if (stats.isSymbolicLink()) return { policy: defaultPolicy, errors: ["policy file may not be a symbolic link"] };
    const raw = parse(await readFile(candidate, "utf8")) as Record<string, unknown> | null;
    if (!raw || typeof raw !== "object") return { policy: defaultPolicy, path: candidate, errors: ["policy must be a YAML mapping"] };
    if (raw["version"] !== 1) errors.push("policy version must be 1");
    const profile = raw["profile"] ?? defaultPolicy.profile;
    if (!["quick", "standard", "deep", "offline", "online"].includes(String(profile))) errors.push("profile is invalid");
    const failOn = raw["failOn"] ?? defaultPolicy.failOn;
    if (!severities.includes(failOn as Severity)) errors.push("failOn is invalid");
    const rawSuppressions = Array.isArray(raw["suppressions"]) ? raw["suppressions"] : [];
    if (raw["suppressions"] !== undefined && !Array.isArray(raw["suppressions"])) errors.push("suppressions must be an array");
    const suppressions: Suppression[] = [];
    for (const [index, value] of rawSuppressions.entries()) {
      if (!value || typeof value !== "object") { errors.push(`suppressions[${index}] must be a mapping`); continue; }
      const item = value as Record<string, unknown>;
      if (typeof item["reason"] !== "string" || !item["reason"].trim()) { errors.push(`suppressions[${index}] requires a reason`); continue; }
      if (item["id"] === undefined && item["fingerprint"] === undefined) { errors.push(`suppressions[${index}] requires id or fingerprint`); continue; }
      if (item["expires"] !== undefined && (typeof item["expires"] !== "string" || Number.isNaN(Date.parse(item["expires"])))) { errors.push(`suppressions[${index}].expires must be an ISO date`); continue; }
      suppressions.push({
        reason: item["reason"],
        ...(typeof item["id"] === "string" ? { id: item["id"] } : {}),
        ...(typeof item["fingerprint"] === "string" ? { fingerprint: item["fingerprint"] } : {}),
        ...(typeof item["expires"] === "string" ? { expires: item["expires"] } : {})
      });
    }
    const policy: SecurityPolicy = {
      version: 1,
      profile: ["quick", "standard", "deep", "offline", "online"].includes(String(profile)) ? profile as SecurityPolicy["profile"] : defaultPolicy.profile,
      failOn: severities.includes(failOn as Severity) ? failOn as Severity : defaultPolicy.failOn,
      online: typeof raw["online"] === "boolean" ? raw["online"] : defaultPolicy.online,
      exclude: stringArray(raw["exclude"], "exclude", errors),
      scanners: raw["scanners"] === undefined ? defaultPolicy.scanners : stringArray(raw["scanners"], "scanners", errors),
      suppressions
    };
    return { policy, path: candidate, errors };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT" && !explicitPath) return { policy: defaultPolicy, errors: [] };
    return { policy: defaultPolicy, errors: [error instanceof Error ? error.message : String(error)] };
  }
}

export function applySuppressions(findings: Finding[], suppressions: Suppression[], now = new Date()): { findings: Finding[]; suppressed: Array<{ finding: Finding; reason: string }>; warnings: string[] } {
  const kept: Finding[] = [];
  const suppressed: Array<{ finding: Finding; reason: string }> = [];
  const warnings: string[] = [];
  for (const finding of findings) {
    const suppression = suppressions.find((item) => (item.id === finding.id || item.fingerprint === finding.fingerprint));
    if (!suppression) { kept.push(finding); continue; }
    if (suppression.expires && new Date(suppression.expires).getTime() < now.getTime()) {
      warnings.push(`Suppression for ${finding.id} expired on ${suppression.expires}`);
      kept.push(finding);
      continue;
    }
    suppressed.push({ finding, reason: suppression.reason });
  }
  return { findings: kept, suppressed, warnings };
}

export async function loadBaseline(root: string, file: string): Promise<{ baseline?: FindingBaseline; errors: string[] }> {
  const resolvedRoot = path.resolve(root);
  const candidate = path.resolve(resolvedRoot, file);
  const relative = path.relative(resolvedRoot, candidate);
  if (relative.startsWith("..") || path.isAbsolute(relative)) return { errors: ["baseline path must stay within the scan root"] };
  try {
    const stats = await lstat(candidate);
    if (stats.isSymbolicLink()) return { errors: ["baseline file may not be a symbolic link"] };
    const value = JSON.parse(await readFile(candidate, "utf8")) as Partial<FindingBaseline>;
    if (value.version !== 1 || typeof value.createdAt !== "string" || typeof value.reason !== "string" || !value.reason.trim() || !Array.isArray(value.fingerprints) || value.fingerprints.some((item) => typeof item !== "string")) {
      return { errors: ["baseline must use version 1 with createdAt, reason, and string fingerprints"] };
    }
    return { baseline: value as FindingBaseline, errors: [] };
  } catch (error) {
    return { errors: [error instanceof Error ? error.message : String(error)] };
  }
}

export function applyBaseline(findings: Finding[], baseline: FindingBaseline): { findings: Finding[]; baselined: Finding[] } {
  const fingerprints = new Set(baseline.fingerprints);
  const baselined = findings.filter((finding) => fingerprints.has(finding.fingerprint));
  return { findings: findings.filter((finding) => !fingerprints.has(finding.fingerprint)), baselined };
}

export function createBaseline(findings: Finding[], reason: string): FindingBaseline {
  if (!reason.trim()) throw new Error("Baseline reason is required");
  return { version: 1, createdAt: new Date().toISOString(), reason, fingerprints: [...new Set(findings.map((finding) => finding.fingerprint))].sort() };
}

export function meetsThreshold(findings: Finding[], threshold: Severity): boolean {
  const rank = new Map(severities.map((severity, index) => [severity, index]));
  const thresholdRank = rank.get(threshold) ?? 1;
  return findings.some((finding) => (rank.get(finding.severity) ?? severities.length) <= thresholdRank);
}
