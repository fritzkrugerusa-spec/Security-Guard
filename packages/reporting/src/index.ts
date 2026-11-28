import type { Dependency, Finding, ScanResult } from "../../security-core/src/types.js";
import { createHash } from "node:crypto";

export type ReportFormat = "terminal" | "json" | "markdown" | "html" | "sarif";

function escapeMarkdown(value: string): string {
  return value.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function escapeHtml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function location(finding: Finding): string {
  if (!finding.location) return finding.component;
  return `${finding.location.path}${finding.location.line ? `:${finding.location.line}` : ""}`;
}

export function terminalReport(result: ScanResult): string {
  const lines = [
    `Security Guard — ${result.findings.length} finding(s)`,
    `Scope: ${result.metadata.root}`,
    `Profile: ${result.metadata.profile} (${result.metadata.online ? "online" : "offline"})`,
    `Files: ${result.metadata.filesSelected}/${result.metadata.filesDiscovered} selected; categories: ${result.metadata.categories.join(", ")}`,
    ""
  ];
  for (const finding of result.findings) {
    lines.push(`[${finding.severity.toUpperCase()}] ${finding.id} ${finding.title}`);
    lines.push(`  ${location(finding)} · ${finding.confidence} confidence · ${finding.state}${finding.cwe ? ` · ${finding.cwe}` : ""}`);
    lines.push(`  ${finding.evidence}`);
    lines.push(`  Fix: ${finding.remediation}`, "");
  }
  lines.push(`Scanners: ${result.scanners.map((scanner) => `${scanner.name}=${scanner.status}${scanner.detail ? ` (${scanner.detail})` : ""}`).join(", ") || "none"}`);
  lines.push(`Skipped: ${result.skipped.length}; errors: ${result.errors.length}`);
  if (result.metadata.limitations.length) lines.push(`Limitations: ${result.metadata.limitations.join(" ")}`);
  lines.push("No security tool can guarantee that an application is secure.");
  return lines.join("\n");
}

export function markdownReport(result: ScanResult): string {
  const lines = [
    "# Security Guard report", "",
    `- Scope: \`${escapeMarkdown(result.metadata.root)}\``,
    `- Profile: ${result.metadata.profile}`,
    `- Online checks: ${result.metadata.online ? "enabled" : "disabled"}`,
    `- Files selected: ${result.metadata.filesSelected} of ${result.metadata.filesDiscovered}`,
    `- Categories: ${result.metadata.categories.map(escapeMarkdown).join(", ")}`,
    `- Findings: ${result.findings.length}`,
    `- Skipped paths: ${result.skipped.length}`,
    "", "## Findings", ""
  ];
  if (result.findings.length === 0) lines.push("No findings were produced by the checks that completed. This is not a guarantee of security.", "");
  for (const finding of result.findings) {
    lines.push(`### ${escapeMarkdown(finding.title)} (${finding.id})`, "");
    lines.push(`- Severity: **${finding.severity}**; confidence: **${finding.confidence}**; state: **${finding.state}**`);
    lines.push(`- Component: \`${escapeMarkdown(location(finding))}\``);
    if (finding.cwe) lines.push(`- CWE: ${finding.cwe}`);
    if (finding.advisoryIds?.length) lines.push(`- Advisories: ${finding.advisoryIds.map(escapeMarkdown).join(", ")}`);
    lines.push(`- Evidence: ${escapeMarkdown(finding.evidence)}`);
    lines.push(`- Risk: ${escapeMarkdown(finding.risk)}`);
    lines.push(`- Remediation: ${escapeMarkdown(finding.remediation)}`);
    lines.push(`- Verification: ${finding.verification}; source: ${escapeMarkdown(finding.source)}`, "");
  }
  lines.push("## Coverage", "");
  lines.push(`Scanners: ${result.scanners.map((scanner) => `${scanner.name} (${scanner.status}${scanner.detail ? `: ${escapeMarkdown(scanner.detail)}` : ""})`).join(", ") || "none"}.`);
  if (result.metadata.databaseFreshness) lines.push(`Database freshness: ${Object.entries(result.metadata.databaseFreshness).map(([source, checked]) => `${escapeMarkdown(source)}=${escapeMarkdown(checked)}`).join(", ")}.`);
  if (result.skipped.length) lines.push(`Skipped: ${result.skipped.map((item) => `\`${escapeMarkdown(item.path)}\` (${escapeMarkdown(item.reason)})`).join(", ")}.`);
  if (result.errors.length) lines.push(`Failed checks: ${result.errors.map(escapeMarkdown).join("; ")}.`);
  if (result.metadata.limitations.length) lines.push(`Known limitations: ${result.metadata.limitations.map(escapeMarkdown).join(" ")}`);
  lines.push("", "Security Guard does not provide a blanket guarantee that the application is secure.");
  return lines.join("\n");
}

export function htmlReport(result: ScanResult): string {
  const rows = result.findings.map((finding) => `<tr><td>${escapeHtml(finding.severity)}</td><td>${escapeHtml(finding.id)}</td><td>${escapeHtml(finding.title)}</td><td>${escapeHtml(location(finding))}</td><td>${escapeHtml(finding.confidence)}</td><td>${escapeHtml(finding.evidence)}</td><td>${escapeHtml(finding.remediation)}</td></tr>`).join("");
  const scanners = result.scanners.map((scanner) => `${scanner.name}=${scanner.status}${scanner.detail ? ` (${scanner.detail})` : ""}`).join(", ") || "none";
  const skipped = result.skipped.length ? `<ul>${result.skipped.map((item) => `<li><code>${escapeHtml(item.path)}</code>: ${escapeHtml(item.reason)}</li>`).join("")}</ul>` : "<p>None.</p>";
  const errors = result.errors.length ? `<ul>${result.errors.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : "<p>None.</p>";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Security Guard report</title><style>body{font:16px system-ui,sans-serif;max-width:1200px;margin:2rem auto;padding:0 1rem;color:#18202a}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccd4dd;padding:.55rem;text-align:left;vertical-align:top}th{background:#eef2f6}code{word-break:break-all}</style></head><body><h1>Security Guard report</h1><p>Scope: <code>${escapeHtml(result.metadata.root)}</code>. Profile: ${escapeHtml(result.metadata.profile)}. Findings: ${result.findings.length}. Files: ${result.metadata.filesSelected}/${result.metadata.filesDiscovered} selected. Categories: ${escapeHtml(result.metadata.categories.join(", "))}.</p><table><thead><tr><th>Severity</th><th>ID</th><th>Title</th><th>Location</th><th>Confidence</th><th>Evidence</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table><h2>Coverage</h2><p>Scanners: ${escapeHtml(scanners)}.</p><h3>Skipped paths</h3>${skipped}<h3>Failed checks</h3>${errors}<p>Security Guard does not provide a blanket guarantee that the application is secure.</p></body></html>`;
}

export function sarifReport(result: ScanResult): string {
  const rules = [...new Map(result.findings.map((finding) => [finding.ruleId, {
    id: finding.ruleId,
    shortDescription: { text: finding.title },
    help: { text: finding.remediation },
    properties: { severity: finding.severity, confidence: finding.confidence, ...(finding.cwe ? { tags: [finding.cwe] } : {}) }
  }])).values()];
  const ruleIndex = new Map(rules.map((rule, index) => [rule.id, index]));
  const level: Record<Finding["severity"], string> = { critical: "error", high: "error", medium: "warning", low: "note", info: "none" };
  const sarif = {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [{
      tool: { driver: { name: "Security Guard", version: "0.1.0", rules } },
      results: result.findings.map((finding) => ({
        ruleId: finding.ruleId, ruleIndex: ruleIndex.get(finding.ruleId), level: level[finding.severity],
        message: { text: `${finding.title}: ${finding.risk}` },
        fingerprints: { "security-guard/v1": finding.fingerprint },
        ...(finding.location ? { locations: [{ physicalLocation: { artifactLocation: { uri: finding.location.path.replace(/\\/g, "/") }, region: { startLine: finding.location.line ?? 1, startColumn: finding.location.column ?? 1 } } }] } : {})
      })),
      invocations: [{ executionSuccessful: result.errors.length === 0, toolExecutionNotifications: result.errors.map((message) => ({ level: "error", message: { text: message } })) }]
    }]
  };
  return JSON.stringify(sarif, null, 2);
}

export function renderReport(result: ScanResult, format: ReportFormat): string {
  switch (format) {
    case "json": return JSON.stringify(result, null, 2);
    case "markdown": return markdownReport(result);
    case "html": return htmlReport(result);
    case "sarif": return sarifReport(result);
    case "terminal": return terminalReport(result);
  }
}

export function cyclonedxSbom(dependencies: Dependency[]): string {
  const identity = deterministicUuid(dependencies);
  return JSON.stringify({
    bomFormat: "CycloneDX", specVersion: "1.5", serialNumber: `urn:uuid:${identity}`, version: 1,
    metadata: { timestamp: generatedAt(), tools: { components: [{ type: "application", name: "security-guard", version: "0.1.0" }] } },
    components: dependencies.map((dependency) => ({ type: "library", group: "", name: dependency.name, version: dependency.version, purl: purl(dependency), ...(dependency.license ? { licenses: [{ license: { id: dependency.license } }] } : {}), properties: [{ name: "security-guard:manifest", value: dependency.manifest }] }))
  }, null, 2);
}

function generatedAt(): string {
  const epoch = process.env["SOURCE_DATE_EPOCH"];
  if (epoch && /^\d+$/.test(epoch)) return new Date(Number(epoch) * 1000).toISOString();
  return new Date().toISOString();
}

function deterministicUuid(dependencies: Dependency[]): string {
  const input = dependencies.map((dependency) => `${dependency.ecosystem}:${dependency.name}@${dependency.version}`).sort().join("\n");
  const value = createHash("sha256").update(input).digest("hex").slice(0, 32).split("");
  value[12] = "5";
  value[16] = ((Number.parseInt(value[16] ?? "0", 16) & 0x3) | 0x8).toString(16);
  const hex = value.join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function purl(dependency: Dependency): string {
  const types: Record<string, string> = { npm: "npm", PyPI: "pypi", "crates.io": "cargo", Go: "golang", Packagist: "composer", NuGet: "nuget", Maven: "maven" };
  return `pkg:${types[dependency.ecosystem] ?? dependency.ecosystem.toLowerCase()}/${encodeURIComponent(dependency.name)}@${encodeURIComponent(dependency.version)}`;
}

export function spdxSbom(dependencies: Dependency[]): string {
  const identity = deterministicUuid(dependencies);
  return JSON.stringify({
    spdxVersion: "SPDX-2.3", dataLicense: "CC0-1.0", SPDXID: "SPDXRef-DOCUMENT", name: "security-guard-sbom",
    documentNamespace: `https://security-guard.invalid/spdx/${identity}`, creationInfo: { created: generatedAt(), creators: ["Tool: security-guard-0.1.0"] },
    packages: dependencies.map((dependency, index) => ({ name: dependency.name, SPDXID: `SPDXRef-Package-${index + 1}`, versionInfo: dependency.version, downloadLocation: "NOASSERTION", filesAnalyzed: false, licenseConcluded: dependency.license ?? "NOASSERTION", licenseDeclared: dependency.license ?? "NOASSERTION", externalRefs: [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: purl(dependency) }] }))
  }, null, 2);
}
