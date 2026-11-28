import { describe, expect, it } from "vitest";
import { cyclonedxSbom, htmlReport, sarifReport } from "../packages/reporting/src/index.js";
import type { ScanResult } from "../packages/security-core/src/types.js";

const report: ScanResult = {
  schemaVersion: "1.0.0",
  metadata: { startedAt: "2026-01-01T00:00:00Z", completedAt: "2026-01-01T00:00:01Z", profile: "offline", root: "/tmp/project", online: false, changedFiles: false, filesDiscovered: 1, filesSelected: 1, categories: ["all"], limitations: [] },
  project: { root: "/tmp/project", languages: [], frameworks: [], manifests: [], lockfiles: [], infrastructure: [], ci: [], agents: [], monorepo: false },
  findings: [{ id: "SG-1", ruleId: "SG-XSS-001", title: "<script>alert(1)</script>", severity: "high", confidence: "high", state: "confirmed", component: "a.ts", location: { path: "a.ts", line: 1 }, evidence: "<img onerror=x>", risk: "risk", remediation: "fix", verification: "not-verified", source: "test", fingerprint: "abc" }],
  dependencies: [], skipped: [], scanners: [], errors: []
};

describe("reporting", () => {
  it("escapes untrusted HTML content", () => {
    const html = htmlReport(report);
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("emits SARIF 2.1.0 with stable fingerprints", () => {
    const sarif = JSON.parse(sarifReport(report)) as Record<string, unknown>;
    expect(sarif["version"]).toBe("2.1.0");
    expect(JSON.stringify(sarif)).toContain("security-guard/v1");
  });

  it("supports reproducible SBOM timestamps and identifiers", () => {
    const previous = process.env["SOURCE_DATE_EPOCH"];
    process.env["SOURCE_DATE_EPOCH"] = "0";
    try {
      const dependency = [{ ecosystem: "npm", name: "alpha", version: "1.0.0", direct: true, manifest: "package-lock.json" }];
      expect(cyclonedxSbom(dependency)).toBe(cyclonedxSbom(dependency));
      expect(cyclonedxSbom(dependency)).toContain("1970-01-01T00:00:00.000Z");
    } finally {
      if (previous === undefined) delete process.env["SOURCE_DATE_EPOCH"];
      else process.env["SOURCE_DATE_EPOCH"] = previous;
    }
  });
});
