import { mkdtemp, mkdir, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { discoverFiles } from "../packages/security-core/src/files.js";
import { matchGlob } from "../packages/security-core/src/glob.js";

describe("safe file discovery", () => {
  it("excludes dependency trees at the directory boundary and skips symlinks", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-files-"));
    await mkdir(path.join(root, "src"));
    await mkdir(path.join(root, "node_modules", "package"), { recursive: true });
    await writeFile(path.join(root, "src", "index.ts"), "export {};\n");
    await writeFile(path.join(root, "node_modules", "package", "index.js"), "ignored\n");
    await symlink(path.join(os.tmpdir(), "outside-security-guard"), path.join(root, "outside-link"));
    const result = await discoverFiles(root);
    expect(result.files).toEqual(["src/index.ts"]);
    expect(result.skipped).toContainEqual({ path: "node_modules", reason: "excluded" });
    expect(result.skipped).toContainEqual({ path: "outside-link", reason: "symbolic link not followed" });
  });

  it("supports bounded glob exclusions", () => {
    expect(matchGlob("generated/api/client.ts", "generated/**")).toBe(true);
    expect(matchGlob("src/client.ts", "generated/**")).toBe(false);
    expect(matchGlob("src/client.ts", "src/*.ts")).toBe(true);
  });
});
