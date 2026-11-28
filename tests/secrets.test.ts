import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { scanSecrets } from "../packages/scanner-adapters/src/secrets.js";

describe("secret scanner", () => {
  it("redacts secret material and creates a stable fingerprint", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-secrets-"));
    const secret = ["ghp_", "A".repeat(40)].join("");
    await writeFile(path.join(root, ".env"), `ACCESS_TOKEN=${secret}\n`);
    const first = await scanSecrets(root, [".env"], 1024);
    const second = await scanSecrets(root, [".env"], 1024);
    expect(first.findings).toHaveLength(1);
    expect(JSON.stringify(first)).not.toContain(secret);
    expect(first.findings[0]?.fingerprint).toBe(second.findings[0]?.fingerprint);
    expect(first.findings[0]?.evidence).toMatch(/^\[REDACTED/);
  });

  it("skips oversized files without reading them", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-large-"));
    await writeFile(path.join(root, "large.txt"), "x".repeat(2048));
    const result = await scanSecrets(root, ["large.txt"], 1024);
    expect(result.findings).toHaveLength(0);
    expect(result.skipped[0]?.reason).toContain("exceeding");
  });
});
