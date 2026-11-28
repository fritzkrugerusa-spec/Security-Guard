import { createHash, randomBytes } from "node:crypto";
import { copyFile, lstat, mkdir, readFile, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";

const manifestName = ".security-guard-install.json";

interface InstallManifest {
  schemaVersion: 1;
  package: "security-guard";
  version: string;
  installedAt: string;
  files: Record<string, string>;
}

export interface InstallResult {
  destination: string;
  backup?: string;
  files: number;
}

async function exists(candidate: string): Promise<boolean> {
  try { await lstat(candidate); return true; } catch { return false; }
}

function hash(content: Buffer): string {
  return createHash("sha256").update(content).digest("hex");
}

async function sourceFiles(root: string): Promise<string[]> {
  const files: string[] = [];
  async function walk(directory: string): Promise<void> {
    for (const entry of await readdir(directory, { withFileTypes: true })) {
      const absolute = path.join(directory, entry.name);
      const relative = path.relative(root, absolute).split(path.sep).join("/");
      const stats = await lstat(absolute);
      if (stats.isSymbolicLink()) throw new Error(`Skill source contains forbidden symbolic link: ${relative}`);
      if (stats.isDirectory()) await walk(absolute);
      else if (stats.isFile()) files.push(relative);
    }
  }
  await walk(root);
  return files.sort();
}

function assertSafeDestination(destination: string): void {
  const resolved = path.resolve(destination);
  const parsed = path.parse(resolved);
  if (resolved === parsed.root || path.basename(resolved) !== "security-guard") throw new Error(`Refusing unsafe installation destination: ${resolved}`);
}

async function assertNoSymlinkComponents(destination: string): Promise<void> {
  const resolved = path.resolve(destination);
  const parsed = path.parse(resolved);
  const relativeParts = resolved.slice(parsed.root.length).split(path.sep).filter(Boolean);
  let current = parsed.root;
  for (const part of relativeParts) {
    current = path.join(current, part);
    try {
      const stats = await lstat(current);
      if (stats.isSymbolicLink()) throw new Error(`Refusing installation path containing symbolic link: ${current}`);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw error;
    }
  }
}

async function readManifest(destination: string): Promise<InstallManifest | undefined> {
  try {
    const value = JSON.parse(await readFile(path.join(destination, manifestName), "utf8")) as InstallManifest;
    return value.schemaVersion === 1 && value.package === "security-guard" ? value : undefined;
  } catch { return undefined; }
}

export async function installationStatus(destination: string): Promise<{ installed: boolean; owned: boolean; modified: string[]; version?: string }> {
  if (!await exists(destination)) return { installed: false, owned: false, modified: [] };
  const manifest = await readManifest(destination);
  if (!manifest) return { installed: true, owned: false, modified: [] };
  const modified: string[] = [];
  for (const [file, expected] of Object.entries(manifest.files)) {
    try {
      const content = await readFile(path.join(destination, file));
      if (hash(content) !== expected) modified.push(file);
    } catch { modified.push(file); }
  }
  return { installed: true, owned: true, modified, version: manifest.version };
}

export async function installSkill(source: string, destination: string, options: { version: string; overwrite: boolean }): Promise<InstallResult> {
  assertSafeDestination(destination);
  await assertNoSymlinkComponents(destination);
  const sourceRoot = path.resolve(source);
  const sourceStat = await stat(sourceRoot);
  if (!sourceStat.isDirectory()) throw new Error("Skill source is not a directory");
  if (!await exists(path.join(sourceRoot, "SKILL.md"))) throw new Error("Skill source has no SKILL.md");
  const current = await installationStatus(destination);
  if (current.installed && !options.overwrite) throw new Error(`Destination already exists: ${destination}. Explicit overwrite confirmation is required.`);
  if (current.installed && !current.owned) throw new Error(`Destination is not owned by Security Guard and will not be overwritten: ${destination}`);

  const parent = path.dirname(destination);
  await mkdir(parent, { recursive: true });
  const stage = path.join(parent, `.security-guard.stage-${process.pid}-${randomBytes(6).toString("hex")}`);
  const files = await sourceFiles(sourceRoot);
  const hashes: Record<string, string> = {};
  let backup: string | undefined;
  try {
    await mkdir(stage, { recursive: false });
    for (const file of files) {
      const sourceFile = path.join(sourceRoot, file);
      const destinationFile = path.join(stage, file);
      const relativeCheck = path.relative(stage, destinationFile);
      if (relativeCheck.startsWith("..") || path.isAbsolute(relativeCheck)) throw new Error(`Unsafe skill path: ${file}`);
      await mkdir(path.dirname(destinationFile), { recursive: true });
      await copyFile(sourceFile, destinationFile);
      hashes[file] = hash(await readFile(destinationFile));
    }
    const manifest: InstallManifest = { schemaVersion: 1, package: "security-guard", version: options.version, installedAt: new Date().toISOString(), files: hashes };
    await writeFile(path.join(stage, manifestName), `${JSON.stringify(manifest, null, 2)}\n`, { encoding: "utf8", flag: "wx", mode: 0o600 });
    if (current.installed) {
      backup = `${destination}.backup-${new Date().toISOString().replace(/[:.]/g, "-")}`;
      await rename(destination, backup);
    }
    try { await rename(stage, destination); }
    catch (error) {
      if (backup && await exists(backup) && !await exists(destination)) await rename(backup, destination);
      throw error;
    }
    return { destination, ...(backup ? { backup } : {}), files: files.length };
  } finally {
    if (await exists(stage)) await rm(stage, { recursive: true, force: true });
  }
}

export async function uninstallSkill(destination: string, options: { force: boolean }): Promise<{ destination: string; recoveryPath: string }> {
  assertSafeDestination(destination);
  await assertNoSymlinkComponents(destination);
  const status = await installationStatus(destination);
  if (!status.installed) throw new Error(`Security Guard is not installed at ${destination}`);
  if (!status.owned) throw new Error(`Refusing to remove unowned directory: ${destination}`);
  if (status.modified.length && !options.force) throw new Error(`Installed files were modified (${status.modified.join(", ")}); use --force only after review.`);
  const recoveryPath = `${destination}.removed-${new Date().toISOString().replace(/[:.]/g, "-")}`;
  await rename(destination, recoveryPath);
  return { destination, recoveryPath };
}
