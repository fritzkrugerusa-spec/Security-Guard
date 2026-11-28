import path from "node:path";
import { findingId, stableHash } from "../../security-core/src/hash.js";
import type { Finding } from "../../security-core/src/types.js";

export type StructuredParser = "semgrep" | "bandit" | "pip-audit" | "gitleaks" | "trufflehog" | "osv-scanner" | "trivy" | "npm-audit" | "cargo-audit" | "checkov" | "grype" | "hadolint" | "shellcheck";

function record(value: unknown): Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : {};
}

function array(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function strings(value: unknown): string[] {
  return array(value).filter((item): item is string => typeof item === "string");
}

function text(value: unknown, fallback = "unknown", limit = 1000): string {
  return (typeof value === "string" && value.trim() ? value.trim() : fallback).slice(0, limit);
}

function number(value: unknown, fallback = 1): number {
  const parsed = typeof value === "number" ? value : Number(value);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : fallback;
}

function severity(value: unknown, fallback: Finding["severity"] = "info"): Finding["severity"] {
  switch (String(value ?? "").toLowerCase()) {
    case "critical": return "critical";
    case "high": case "error": return "high";
    case "moderate": case "medium": case "warning": case "warn": return "medium";
    case "low": return "low";
    case "info": case "informational": case "style": case "note": return "info";
    default: return fallback;
  }
}

function location(root: string, input: unknown): { component: string; path?: string } {
  const candidate = text(input, "unknown", 1000).replace(/\\/g, "/");
  const absolute = path.isAbsolute(candidate) ? path.resolve(candidate) : path.resolve(root, candidate);
  const relative = path.relative(path.resolve(root), absolute).replace(/\\/g, "/");
  if (!relative || relative === ".") return { component: ".", path: "." };
  if (relative.startsWith("../") || path.isAbsolute(relative)) return { component: "<outside-scan-root>" };
  return { component: relative, path: relative };
}

function identifiers(...values: unknown[]): string[] | undefined {
  const ids = new Set<string>();
  for (const value of values.flatMap((item) => Array.isArray(item) ? item : [item])) {
    if (typeof value !== "string") continue;
    for (const match of value.matchAll(/\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]{12,}|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4})\b/gi)) ids.add(match[0].toUpperCase());
  }
  return ids.size ? [...ids].sort() : undefined;
}

function fixedVersions(vulnerability: Record<string, unknown>): string[] {
  const affected = array(vulnerability["affected"]);
  return [...new Set(affected.flatMap((item) => array(record(item)["ranges"]).flatMap((range) => array(record(range)["events"]).map((event) => record(event)["fixed"]).filter((value): value is string => typeof value === "string"))))];
}

export function parseSemgrep(body: unknown, root: string): Finding[] {
  return array(record(body)["results"]).map((raw) => {
    const item = record(raw);
    const extra = record(item["extra"]);
    const start = record(item["start"]);
    const metadata = record(extra["metadata"]);
    const target = location(root, item["path"]);
    const line = number(start["line"]);
    const rule = text(item["check_id"], "semgrep.unknown", 300);
    const message = text(extra["message"], "Semgrep rule matched");
    const cweValue = metadata["cwe"];
    const cwe = Array.isArray(cweValue) ? text(cweValue[0], "", 100) : typeof cweValue === "string" ? text(cweValue, "", 100) : undefined;
    return { id: findingId(`SEMGREP:${rule}`, target.component, line, message), ruleId: `semgrep:${rule}`, title: message.slice(0, 160), severity: severity(extra["severity"]), confidence: "medium", state: "potential", ...(cwe ? { cwe: /^CWE-/i.test(cwe) ? cwe.toUpperCase() : cwe } : {}), component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: "Semgrep AST/data-flow rule matched; source text omitted from the report.", risk: message, remediation: "Review the matched data flow and apply the Semgrep rule guidance, then rerun the same rule.", verification: "not-verified", source: "Semgrep", fingerprint: stableHash(`${rule}\0${target.component}\0${line}`) };
  });
}

export function parseBandit(body: unknown, root: string): Finding[] {
  return array(record(body)["results"]).map((raw) => {
    const item = record(raw);
    const target = location(root, item["filename"]);
    const line = number(item["line_number"]);
    const rule = text(item["test_id"], "B000", 100);
    const issue = text(item["issue_text"], "Bandit rule matched");
    const confidenceValue = String(item["issue_confidence"] ?? "LOW").toLowerCase();
    const confidence: Finding["confidence"] = confidenceValue === "high" ? "high" : confidenceValue === "medium" ? "medium" : "low";
    return { id: findingId(`BANDIT:${rule}`, target.component, line, issue), ruleId: `bandit:${rule}`, title: issue.slice(0, 160), severity: severity(item["issue_severity"], "low"), confidence, state: "potential", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: "Bandit rule matched; source text omitted from the report.", risk: issue, remediation: text(item["more_info"], "Review Bandit's rule guidance and replace the unsafe construct."), verification: "not-verified", source: "Bandit", fingerprint: stableHash(`${rule}\0${target.component}\0${line}`) };
  });
}

export function parsePipAudit(body: unknown): Finding[] {
  const findings: Finding[] = [];
  for (const rawDependency of array(body)) {
    const dependency = record(rawDependency);
    const name = text(dependency["name"]);
    const version = text(dependency["version"]);
    for (const rawVulnerability of array(dependency["vulns"])) {
      const vulnerability = record(rawVulnerability);
      const advisory = text(vulnerability["id"]);
      const aliases = [...new Set([advisory, ...strings(vulnerability["aliases"])])];
      const fixes = strings(vulnerability["fix_versions"]);
      findings.push({ id: findingId("PIP-AUDIT", "requirements", 1, `${name}@${version}:${advisory}`), ruleId: "pip-audit", title: `Known vulnerability ${advisory} in ${name}`, severity: "info", confidence: "high", state: "confirmed", advisoryIds: aliases, component: `PyPI:${name}@${version}`, evidence: `pip-audit reports ${name}@${version} as affected by ${advisory}; no severity is inferred.`, risk: text(vulnerability["description"], "The resolved version is listed as vulnerable."), remediation: fixes.length ? `Upgrade to a fixed version: ${fixes.join(", ")}.` : "Review the advisory for an available fix or mitigation.", verification: "not-verified", source: "pip-audit", fingerprint: stableHash(`${name}\0${version}\0${advisory}`) });
    }
  }
  return findings;
}

export function parseGitleaks(body: unknown, root: string, source = "Gitleaks"): Finding[] {
  return array(body).map((raw) => {
    const item = record(raw);
    const target = location(root, item["File"]);
    const line = number(item["StartLine"]);
    const rule = text(item["RuleID"], "unknown-secret", 200);
    const description = text(item["Description"], `Potential ${rule} secret`);
    const commit = text(item["Commit"], "", 64);
    const fingerprint = stableHash(`${rule}\0${target.component}\0${line}\0${commit}`);
    return { id: findingId(`GITLEAKS:${rule}`, target.component, line, fingerprint), ruleId: `gitleaks:${rule}`, title: description.slice(0, 160), severity: "high", confidence: "high", state: "potential", cwe: "CWE-798", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: `[REDACTED Gitleaks match; fingerprint=${fingerprint.slice(0, 16)}${commit ? `; commit=${commit.slice(0, 12)}` : ""}]`, risk: "A credential-like value is present in the scanned source or history and may permit unauthorized access.", remediation: "Review without exposing the value, revoke or rotate if real, remove it from active files and history as appropriate, and replace it with a secret-manager reference.", verification: "not-verified", source, fingerprint };
  });
}

export function parseTrufflehog(output: string, root: string): Finding[] {
  const findings: Finding[] = [];
  for (const rawLine of output.split(/\r?\n/).filter(Boolean)) {
    const item = record(JSON.parse(rawLine) as unknown);
    const data = record(record(item["SourceMetadata"])["Data"]);
    const filesystem = record(data["Filesystem"]);
    const git = record(data["Git"]);
    const fileValue = filesystem["file"] ?? filesystem["File"] ?? git["file"] ?? git["File"];
    const target = location(root, fileValue);
    const line = number(filesystem["line"] ?? filesystem["Line"] ?? git["line"] ?? git["Line"]);
    const detector = text(item["DetectorName"], "credential", 200);
    const commit = text(git["commit"] ?? git["Commit"], "", 64);
    const fingerprint = stableHash(`${detector}\0${target.component}\0${line}\0${commit}`);
    findings.push({ id: findingId(`TRUFFLEHOG:${detector}`, target.component, line, fingerprint), ruleId: `trufflehog:${detector.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`, title: `Potential ${detector} credential`, severity: "high", confidence: item["Verified"] === true ? "high" : "medium", state: item["Verified"] === true ? "confirmed" : "potential", cwe: "CWE-798", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: `[REDACTED TruffleHog match; fingerprint=${fingerprint.slice(0, 16)}${commit ? `; commit=${commit.slice(0, 12)}` : ""}]`, risk: "A credential-like value may grant access to an external or internal service.", remediation: "Do not validate it automatically. Review, revoke or rotate if real, remove it safely, and use a secret manager.", verification: "not-verified", source: "TruffleHog (verification disabled)", fingerprint });
  }
  return findings;
}

export function parseOsvScanner(body: unknown, root: string): Finding[] {
  const findings: Finding[] = [];
  for (const rawResult of array(record(body)["results"])) {
    const result = record(rawResult);
    const target = location(root, record(result["source"])["path"]);
    for (const rawPackage of array(result["packages"])) {
      const packageResult = record(rawPackage);
      const pkg = record(packageResult["package"]);
      const name = text(pkg["name"]);
      const version = text(pkg["version"]);
      const ecosystem = text(pkg["ecosystem"]);
      for (const rawVulnerability of array(packageResult["vulnerabilities"])) {
        const vulnerability = record(rawVulnerability);
        const advisory = text(vulnerability["id"]);
        const aliases = [...new Set([advisory, ...strings(vulnerability["aliases"])])];
        const sourceSeverity = record(vulnerability["database_specific"])["severity"];
        const fixes = fixedVersions(vulnerability);
        findings.push({ id: findingId("OSV-SCANNER", target.component, 1, `${ecosystem}:${name}@${version}:${advisory}`), ruleId: "osv-scanner", title: text(vulnerability["summary"], `Known vulnerability ${advisory}`), severity: severity(sourceSeverity), confidence: "high", state: "confirmed", advisoryIds: aliases, component: `${ecosystem}:${name}@${version}`, ...(target.path ? { location: { path: target.path } } : {}), evidence: `OSV-Scanner reports the exact resolved package version as affected by ${advisory}.${sourceSeverity ? ` Source severity: ${String(sourceSeverity)}.` : " No normalized source severity was supplied."}`, risk: text(vulnerability["details"], "The resolved dependency version matches an affected OSV range."), remediation: fixes.length ? `Upgrade to a verified fixed version such as ${fixes.join(", ")} and regenerate the lockfile.` : "Review the OSV advisory for a fixed version or mitigation; do not assume one exists.", verification: "not-verified", source: "OSV-Scanner", fingerprint: stableHash(`${ecosystem}\0${name}\0${version}\0${advisory}`) });
      }
    }
  }
  return findings;
}

export function parseTrivy(body: unknown, root: string): Finding[] {
  const findings: Finding[] = [];
  for (const rawResult of array(record(body)["Results"])) {
    const result = record(rawResult);
    const target = location(root, result["Target"]);
    for (const rawVulnerability of array(result["Vulnerabilities"])) {
      const vulnerability = record(rawVulnerability);
      const advisory = text(vulnerability["VulnerabilityID"]);
      const name = text(vulnerability["PkgName"]);
      const version = text(vulnerability["InstalledVersion"]);
      const fixed = text(vulnerability["FixedVersion"], "", 300);
      const advisoryIds = identifiers(advisory);
      findings.push({ id: findingId("TRIVY-VULN", target.component, 1, `${name}@${version}:${advisory}`), ruleId: "trivy:vulnerability", title: text(vulnerability["Title"], `${advisory} in ${name}`), severity: severity(vulnerability["Severity"]), confidence: "high", state: "confirmed", ...(advisoryIds ? { advisoryIds } : {}), component: `${name}@${version}`, ...(target.path ? { location: { path: target.path } } : {}), evidence: `Trivy reports ${name}@${version} as affected by ${advisory}.`, risk: text(vulnerability["Description"], "The resolved component version is listed as vulnerable."), remediation: fixed ? `Upgrade to a fixed version listed by Trivy: ${fixed}.` : "Review the advisory for a fixed version or mitigation.", verification: "not-verified", source: "Trivy", fingerprint: stableHash(`${name}\0${version}\0${advisory}`) });
    }
    for (const rawMisconfiguration of array(result["Misconfigurations"])) {
      const item = record(rawMisconfiguration);
      const rule = text(item["ID"], "unknown-misconfiguration", 200);
      const metadata = record(item["IacMetadata"]);
      const line = number(metadata["StartLine"]);
      findings.push({ id: findingId(`TRIVY-MISCONFIG:${rule}`, target.component, line, text(item["Message"])), ruleId: `trivy:${rule}`, title: text(item["Title"], rule, 160), severity: severity(item["Severity"]), confidence: "high", state: "confirmed", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: text(item["Message"], "Trivy configuration rule failed."), risk: text(item["Description"], "The infrastructure configuration violates a security control."), remediation: text(item["Resolution"], "Apply the Trivy rule remediation and rescan."), verification: "not-verified", source: "Trivy", fingerprint: stableHash(`${rule}\0${target.component}\0${line}`) });
    }
    for (const rawSecret of array(result["Secrets"])) {
      const item = record(rawSecret);
      const rule = text(item["RuleID"], "unknown-secret", 200);
      const line = number(item["StartLine"]);
      const fingerprint = stableHash(`${rule}\0${target.component}\0${line}`);
      findings.push({ id: findingId(`TRIVY-SECRET:${rule}`, target.component, line, fingerprint), ruleId: `trivy-secret:${rule}`, title: text(item["Title"], `Potential ${rule} secret`, 160), severity: severity(item["Severity"], "high"), confidence: "medium", state: "potential", cwe: "CWE-798", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: `[REDACTED Trivy secret match; fingerprint=${fingerprint.slice(0, 16)}]`, risk: "A credential-like value may enable unauthorized access.", remediation: "Review without exposing the value, revoke or rotate if real, and replace it with a secret-manager reference.", verification: "not-verified", source: "Trivy", fingerprint });
    }
  }
  return findings;
}

export function parseNpmAudit(body: unknown): Finding[] {
  const findings: Finding[] = [];
  for (const [packageName, rawVulnerability] of Object.entries(record(record(body)["vulnerabilities"]))) {
    const vulnerability = record(rawVulnerability);
    const viaObjects = array(vulnerability["via"]).map(record).filter((item) => Object.keys(item).length > 0);
    const title = viaObjects.map((item) => text(item["title"], "", 300)).find(Boolean) ?? `npm audit vulnerability in ${packageName}`;
    const ids = identifiers(...viaObjects.flatMap((item) => [item["url"], item["name"], item["source"]]));
    const range = text(vulnerability["range"], "unknown range", 200);
    const fix = vulnerability["fixAvailable"];
    const fixRecord = record(fix);
    const remediation = fix === false ? "No automatic fix is reported; review the advisory and available dependency updates." : Object.keys(fixRecord).length ? `Upgrade ${text(fixRecord["name"], packageName)} to ${text(fixRecord["version"], "the reported fixed version")}${fixRecord["isSemVerMajor"] === true ? "; this is a semver-major change requiring compatibility review" : ""}.` : "Regenerate the lockfile with a reviewed non-vulnerable dependency version.";
    findings.push({ id: findingId("NPM-AUDIT", "package-lock.json", 1, `${packageName}:${range}:${ids?.join(",") ?? title}`), ruleId: "npm-audit", title: title.slice(0, 160), severity: severity(vulnerability["severity"]), confidence: "high", state: "confirmed", ...(ids ? { advisoryIds: ids } : {}), component: `npm:${packageName}@${range}`, location: { path: "package-lock.json" }, evidence: `npm audit reports ${packageName} in affected range ${range}.`, risk: title, remediation, verification: "not-verified", source: "npm audit", fingerprint: stableHash(`${packageName}\0${range}\0${ids?.join(",") ?? title}`) });
  }
  return findings;
}

export function parseCargoAudit(body: unknown): Finding[] {
  const findings: Finding[] = [];
  for (const rawItem of array(record(record(body)["vulnerabilities"])["list"])) {
    const item = record(rawItem);
    const advisory = record(item["advisory"]);
    const pkg = record(item["package"]);
    const versions = record(item["versions"]);
    const id = text(advisory["id"], "RUSTSEC-UNKNOWN");
    const name = text(pkg["name"]);
    const version = text(pkg["version"]);
    const patched = strings(versions["patched"]);
    const ids = [...new Set([id, ...strings(advisory["aliases"])])];
    findings.push({ id: findingId("CARGO-AUDIT", "Cargo.lock", 1, `${name}@${version}:${id}`), ruleId: "cargo-audit", title: text(advisory["title"], `${id} in ${name}`, 160), severity: severity(advisory["severity"]), confidence: "high", state: "confirmed", advisoryIds: ids, component: `crates.io:${name}@${version}`, location: { path: "Cargo.lock" }, evidence: `cargo-audit reports ${name}@${version} as affected by ${id}.`, risk: text(advisory["description"], "The resolved crate version matches a RustSec advisory."), remediation: patched.length ? `Upgrade to a patched version satisfying: ${patched.join(", ")}.` : "Review the RustSec advisory for mitigation or a fixed release.", verification: "not-verified", source: "cargo-audit", fingerprint: stableHash(`${name}\0${version}\0${id}`) });
  }
  return findings;
}

export function parseCheckov(body: unknown, root: string): Finding[] {
  const reports = Array.isArray(body) ? body : [body];
  const findings: Finding[] = [];
  for (const rawReport of reports) {
    for (const rawCheck of array(record(record(rawReport)["results"])["failed_checks"])) {
      const check = record(rawCheck);
      const target = location(root, check["file_path"]);
      const range = array(check["file_line_range"]);
      const line = number(Array.isArray(range[0]) ? range[0][0] : range[0]);
      const rule = text(check["check_id"], "CKV_UNKNOWN", 200);
      const title = text(check["check_name"], rule, 160);
      findings.push({ id: findingId(`CHECKOV:${rule}`, target.component, line, text(check["resource"])), ruleId: `checkov:${rule}`, title, severity: severity(check["severity"]), confidence: "high", state: "confirmed", component: target.component, ...(target.path ? { location: { path: target.path, line } } : {}), evidence: `Checkov rule ${rule} failed for ${text(check["resource"], "an infrastructure resource", 300)}.`, risk: title, remediation: text(check["guideline"], "Apply the Checkov rule guidance and rescan."), verification: "not-verified", source: "Checkov", fingerprint: stableHash(`${rule}\0${target.component}\0${line}\0${text(check["resource"])}`) });
    }
  }
  return findings;
}

export function parseGrype(body: unknown, root: string): Finding[] {
  return array(record(body)["matches"]).map((raw) => {
    const match = record(raw);
    const vulnerability = record(match["vulnerability"]);
    const artifact = record(match["artifact"]);
    const advisory = text(vulnerability["id"]);
    const name = text(artifact["name"]);
    const version = text(artifact["version"]);
    const firstLocation = record(array(artifact["locations"])[0]);
    const target = location(root, firstLocation["path"]);
    const fixes = strings(record(vulnerability["fix"])["versions"]);
    const advisoryIds = identifiers(advisory);
    return { id: findingId("GRYPE", target.component, 1, `${name}@${version}:${advisory}`), ruleId: "grype", title: `${advisory} in ${name}`, severity: severity(vulnerability["severity"]), confidence: "high", state: "confirmed", ...(advisoryIds ? { advisoryIds } : {}), component: `${text(artifact["type"], "package")}:${name}@${version}`, ...(target.path ? { location: { path: target.path } } : {}), evidence: `Grype reports ${name}@${version} as affected by ${advisory}.`, risk: text(vulnerability["description"], "The discovered component version matches a vulnerability record."), remediation: fixes.length ? `Upgrade to a fixed version: ${fixes.join(", ")}.` : "Review the advisory for a fix or mitigation.", verification: "not-verified", source: "Grype", fingerprint: stableHash(`${name}\0${version}\0${advisory}`) };
  });
}

export function parseHadolint(body: unknown, root: string): Finding[] {
  return array(body).map((raw) => {
    const item = record(raw);
    const target = location(root, item["file"]);
    const line = number(item["line"]);
    const rule = text(item["code"], "DL0000", 100);
    const message = text(item["message"], "Hadolint rule matched");
    return { id: findingId(`HADOLINT:${rule}`, target.component, line, message), ruleId: `hadolint:${rule}`, title: message.slice(0, 160), severity: severity(item["level"], "low"), confidence: "high", state: "potential", component: target.component, ...(target.path ? { location: { path: target.path, line, column: number(item["column"]) } } : {}), evidence: `Hadolint rule ${rule} matched; Dockerfile source text is omitted.`, risk: message, remediation: `Review Hadolint ${rule} guidance and update the Dockerfile.`, verification: "not-verified", source: "Hadolint", fingerprint: stableHash(`${rule}\0${target.component}\0${line}`) };
  });
}

export function parseShellCheck(body: unknown, root: string): Finding[] {
  const comments = Array.isArray(body) ? body : array(record(body)["comments"]);
  return comments.map((raw) => {
    const item = record(raw);
    const target = location(root, item["file"]);
    const line = number(item["line"]);
    const code = number(item["code"], 0);
    const rule = `SC${code}`;
    const message = text(item["message"], "ShellCheck rule matched");
    return { id: findingId(`SHELLCHECK:${rule}`, target.component, line, message), ruleId: `shellcheck:${rule}`, title: message.slice(0, 160), severity: severity(item["level"], "low"), confidence: "high", state: "potential", component: target.component, ...(target.path ? { location: { path: target.path, line, column: number(item["column"]) } } : {}), evidence: `ShellCheck rule ${rule} matched; shell source text is omitted.`, risk: message, remediation: `Apply the ShellCheck ${rule} guidance and rerun ShellCheck.`, verification: "not-verified", source: "ShellCheck", fingerprint: stableHash(`${rule}\0${target.component}\0${line}`) };
  });
}

export function parseStructuredOutput(parser: Exclude<StructuredParser, "gitleaks" | "trufflehog">, body: unknown, root: string): Finding[] {
  switch (parser) {
    case "semgrep": return parseSemgrep(body, root);
    case "bandit": return parseBandit(body, root);
    case "pip-audit": return parsePipAudit(body);
    case "osv-scanner": return parseOsvScanner(body, root);
    case "trivy": return parseTrivy(body, root);
    case "npm-audit": return parseNpmAudit(body);
    case "cargo-audit": return parseCargoAudit(body);
    case "checkov": return parseCheckov(body, root);
    case "grype": return parseGrype(body, root);
    case "hadolint": return parseHadolint(body, root);
    case "shellcheck": return parseShellCheck(body, root);
  }
}
