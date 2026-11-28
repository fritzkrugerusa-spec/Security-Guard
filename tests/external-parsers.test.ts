import { describe, expect, it } from "vitest";
import {
  parseCargoAudit,
  parseCheckov,
  parseGitleaks,
  parseGrype,
  parseHadolint,
  parseNpmAudit,
  parseOsvScanner,
  parseShellCheck,
  parseTrivy,
  parseTrufflehog
} from "../packages/scanner-adapters/src/parsers.js";

const root = "/workspace/project";

describe("external scanner parsers", () => {
  it("redacts every Gitleaks secret-bearing field", () => {
    const secret = ["ghp_", "A".repeat(40)].join("");
    const findings = parseGitleaks([{ RuleID: "github-pat", Description: "GitHub token", File: "src/config.ts", StartLine: 4, Secret: secret, Match: `token=${secret}`, Fingerprint: secret }], root);
    expect(findings).toHaveLength(1);
    expect(JSON.stringify(findings)).not.toContain(secret);
    expect(findings[0]).toEqual(expect.objectContaining({ cwe: "CWE-798", source: "Gitleaks" }));
  });

  it("redacts TruffleHog raw output and disables verification claims", () => {
    const secret = ["AKIA", "B".repeat(16)].join("");
    const output = JSON.stringify({ DetectorName: "AWS", Verified: false, Raw: secret, Redacted: secret, SourceMetadata: { Data: { Filesystem: { file: "/workspace/project/.env", line: 2 } } } });
    const findings = parseTrufflehog(output, root);
    expect(JSON.stringify(findings)).not.toContain(secret);
    expect(findings[0]).toEqual(expect.objectContaining({ state: "potential", source: "TruffleHog (verification disabled)" }));
  });

  it("maps OSV-Scanner exact package findings", () => {
    const findings = parseOsvScanner({ results: [{ source: { path: "/workspace/project/package-lock.json" }, packages: [{ package: { name: "alpha", version: "1.0.0", ecosystem: "npm" }, vulnerabilities: [{ id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2026-12345"], summary: "Prototype issue", database_specific: { severity: "HIGH" }, affected: [{ ranges: [{ events: [{ fixed: "1.0.1" }] }] }] }] }] }] }, root);
    expect(findings[0]).toEqual(expect.objectContaining({ severity: "high", state: "confirmed", component: "npm:alpha@1.0.0" }));
    expect(findings[0]?.remediation).toContain("1.0.1");
  });

  it("parses Trivy vulnerabilities, IaC failures, and secrets without Match", () => {
    const secret = ["xoxb-", "C".repeat(30)].join("");
    const findings = parseTrivy({ Results: [{ Target: "deploy/app.yaml", Vulnerabilities: [{ VulnerabilityID: "CVE-2026-12345", PkgName: "alpha", InstalledVersion: "1.0.0", FixedVersion: "1.0.1", Severity: "CRITICAL", Title: "Memory issue" }], Misconfigurations: [{ ID: "AVD-KSV-0001", Title: "Privileged", Severity: "HIGH", Message: "privileged true", Resolution: "disable", IacMetadata: { StartLine: 8 } }], Secrets: [{ RuleID: "slack", Title: "Slack token", Severity: "HIGH", StartLine: 2, Match: secret }] }] }, root);
    expect(findings).toHaveLength(3);
    expect(JSON.stringify(findings)).not.toContain(secret);
    expect(findings.map((finding) => finding.state)).toContain("confirmed");
  });

  it("maps npm audit v2 findings without inventing identifiers", () => {
    const findings = parseNpmAudit({ vulnerabilities: { alpha: { severity: "high", range: "<1.2.3", via: [{ title: "Unsafe parsing", url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc" }], fixAvailable: { name: "alpha", version: "1.2.3", isSemVerMajor: false } } } });
    expect(findings[0]).toEqual(expect.objectContaining({ severity: "high", advisoryIds: ["GHSA-AAAA-BBBB-CCCC"], component: "npm:alpha@<1.2.3" }));
  });

  it("maps cargo-audit RustSec output", () => {
    const findings = parseCargoAudit({ vulnerabilities: { list: [{ advisory: { id: "RUSTSEC-2026-0001", title: "Unsound API", severity: "critical", aliases: ["CVE-2026-12345"] }, package: { name: "alpha", version: "0.1.0" }, versions: { patched: [">=0.1.1"] } }] } });
    expect(findings[0]).toEqual(expect.objectContaining({ severity: "critical", component: "crates.io:alpha@0.1.0" }));
  });

  it("keeps Checkov paths inside the scan root", () => {
    const findings = parseCheckov({ results: { failed_checks: [{ check_id: "CKV_K8S_1", check_name: "Do not run privileged", file_path: "/workspace/project/k8s/app.yaml", file_line_range: [[5, 1], [8, 1]], resource: "Deployment.app", severity: "HIGH", guideline: "Disable privileged mode" }] } }, root);
    expect(findings[0]).toEqual(expect.objectContaining({ component: "k8s/app.yaml", location: { path: "k8s/app.yaml", line: 5 } }));
  });

  it("maps Grype package matches", () => {
    const findings = parseGrype({ matches: [{ vulnerability: { id: "CVE-2026-12345", severity: "High", description: "Issue", fix: { versions: ["2.0.1"] } }, artifact: { name: "alpha", version: "2.0.0", type: "npm", locations: [{ path: "package-lock.json" }] } }] }, root);
    expect(findings[0]).toEqual(expect.objectContaining({ severity: "high", component: "npm:alpha@2.0.0" }));
  });

  it("maps Hadolint and ShellCheck structured diagnostics", () => {
    const hadolint = parseHadolint([{ code: "DL3002", message: "Last USER should not be root", line: 3, column: 1, level: "warning", file: "Dockerfile" }], root);
    const shellcheck = parseShellCheck({ comments: [{ file: "scripts/run.sh", line: 2, column: 3, level: "warning", code: 2086, message: "Double quote" }] }, root);
    expect(hadolint[0]?.ruleId).toBe("hadolint:DL3002");
    expect(shellcheck[0]?.ruleId).toBe("shellcheck:SC2086");
  });

  it("does not expose paths reported outside the authorized root", () => {
    const findings = parseHadolint([{ code: "DL3002", message: "root", line: 1, file: "/etc/passwd" }], root);
    expect(findings[0]?.component).toBe("<outside-scan-root>");
    expect(findings[0]?.location).toBeUndefined();
  });
});
