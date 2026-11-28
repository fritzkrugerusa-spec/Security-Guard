import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { applyBaseline, applySuppressions, createBaseline, loadPolicy } from "../packages/policy-engine/src/index.js";
import type { Finding } from "../packages/security-core/src/types.js";

const finding: Finding = {
  id: "SG-TEST", ruleId: "SG-TEST-001", title: "Test", severity: "high", confidence: "high", state: "confirmed",
  component: "test.ts", evidence: "redacted", risk: "risk", remediation: "fix", verification: "not-verified", source: "test", fingerprint: "fingerprint"
};

describe("policy", () => {
  it("requires suppression reasons", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-policy-"));
    await writeFile(path.join(root, "security-guard.yml"), "version: 1\nsuppressions:\n  - id: SG-TEST\n");
    const result = await loadPolicy(root);
    expect(result.errors.join(" ")).toContain("requires a reason");
  });

  it("applies active suppressions and rejects expired ones", () => {
    const active = applySuppressions([finding], [{ id: finding.id, reason: "accepted test fixture", expires: "2030-01-01" }], new Date("2029-01-01"));
    expect(active.suppressed).toHaveLength(1);
    const expired = applySuppressions([finding], [{ id: finding.id, reason: "old exception", expires: "2020-01-01" }], new Date("2029-01-01"));
    expect(expired.findings).toHaveLength(1);
    expect(expired.warnings[0]).toContain("expired");
  });

  it("rejects an explicit policy path outside the scan root", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-policy-root-"));
    const result = await loadPolicy(root, "../outside.yml");
    expect(result.errors).toContain("policy path must stay within the scan root");
  });

  it("creates path-free baselines and removes only matching fingerprints", () => {
    const baseline = createBaseline([finding], "Reviewed legacy issue");
    expect(JSON.stringify(baseline)).not.toContain(finding.component);
    expect(applyBaseline([finding], baseline).baselined).toEqual([finding]);
  });
});
