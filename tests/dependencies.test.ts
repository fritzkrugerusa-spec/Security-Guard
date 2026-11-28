import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { extractDependencies } from "../packages/vulnerability-intelligence/src/dependencies.js";
import { queryOsv } from "../packages/vulnerability-intelligence/src/osv.js";

describe("resolved dependency extraction", () => {
  it("uses exact package-lock versions for direct and transitive packages", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-deps-"));
    const lock = { lockfileVersion: 3, packages: { "": { dependencies: { alpha: "^1" } }, "node_modules/alpha": { version: "1.2.3", license: "MIT", integrity: "sha512-test" }, "node_modules/beta": { version: "2.0.0" } } };
    await writeFile(path.join(root, "package-lock.json"), JSON.stringify(lock));
    const result = await extractDependencies(root, ["package-lock.json"]);
    expect(result.errors).toEqual([]);
    expect(result.dependencies).toContainEqual(expect.objectContaining({ name: "alpha", version: "1.2.3", direct: true }));
    expect(result.dependencies).toContainEqual(expect.objectContaining({ name: "beta", version: "2.0.0", direct: false }));
  });

  it("reports malformed lockfiles without crashing the scan", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-malformed-"));
    await writeFile(path.join(root, "package-lock.json"), "{broken");
    const result = await extractDependencies(root, ["package-lock.json"]);
    expect(result.dependencies).toEqual([]);
    expect(result.errors[0]).toContain("package-lock.json");
  });

  it("uses matching offline OSV cache entries and reports freshness", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-osv-cache-"));
    const cacheFile = path.join(root, ".security-guard", "cache", "osv-v1.json");
    await mkdir(path.dirname(cacheFile), { recursive: true });
    await writeFile(cacheFile, JSON.stringify({ schemaVersion: 1, entries: { "npm:alpha@1.2.3": { checkedAt: new Date().toISOString(), vulns: [{ id: "GHSA-TEST-0000", summary: "Cached test advisory" }] } } }));
    const result = await queryOsv([{ ecosystem: "npm", name: "alpha", version: "1.2.3", direct: true, manifest: "package-lock.json" }], { online: false, cacheFile });
    expect(result.usedCache).toBe(true);
    expect(result.stale).toBe(false);
    expect(result.findings[0]).toEqual(expect.objectContaining({ state: "confirmed", source: "OSV offline cache", advisoryIds: ["GHSA-TEST-0000"] }));
  });
});
