import { mkdtemp, mkdir, readFile, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { installSkill, installationStatus, uninstallSkill } from "../packages/skill-installer/src/index.js";

describe("skill installer", () => {
  it("installs atomically, detects modifications, backs up updates, and uninstalls recoverably", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-install-"));
    const source = path.join(root, "source");
    const destination = path.join(root, ".agents", "skills", "security-guard");
    await mkdir(source);
    await writeFile(path.join(source, "SKILL.md"), "---\nname: security-guard\ndescription: test\n---\n");
    await installSkill(source, destination, { version: "1.0.0", overwrite: false });
    expect((await installationStatus(destination)).owned).toBe(true);
    await writeFile(path.join(destination, "SKILL.md"), "changed\n");
    expect((await installationStatus(destination)).modified).toEqual(["SKILL.md"]);
    await expect(uninstallSkill(destination, { force: false })).rejects.toThrow("modified");
    await writeFile(path.join(source, "SKILL.md"), "---\nname: security-guard\ndescription: updated\n---\n");
    const update = await installSkill(source, destination, { version: "1.1.0", overwrite: true });
    expect(update.backup).toBeTruthy();
    expect(await readFile(path.join(destination, "SKILL.md"), "utf8")).toContain("updated");
    const removed = await uninstallSkill(destination, { force: false });
    expect(await readFile(path.join(removed.recoveryPath, "SKILL.md"), "utf8")).toContain("updated");
  });

  it("refuses to overwrite an unowned destination", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-unowned-"));
    const source = path.join(root, "source");
    const destination = path.join(root, ".agents", "skills", "security-guard");
    await mkdir(source);
    await mkdir(destination, { recursive: true });
    await writeFile(path.join(source, "SKILL.md"), "skill\n");
    await writeFile(path.join(destination, "other.txt"), "user data\n");
    await expect(installSkill(source, destination, { version: "1.0.0", overwrite: true })).rejects.toThrow("not owned");
  });

  it("refuses a destination reached through a symbolic-link parent", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-link-install-"));
    const source = path.join(root, "source");
    const outside = path.join(root, "outside");
    await mkdir(source);
    await mkdir(outside);
    await writeFile(path.join(source, "SKILL.md"), "skill\n");
    await symlink(outside, path.join(root, ".agents"));
    await expect(installSkill(source, path.join(root, ".agents", "skills", "security-guard"), { version: "1.0.0", overwrite: false })).rejects.toThrow("symbolic link");
  });
});
