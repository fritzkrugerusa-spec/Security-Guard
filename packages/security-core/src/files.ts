import { lstat, readdir, realpath } from "node:fs/promises";
import path from "node:path";
import { matchesAny } from "./glob.js";
import type { SkippedPath } from "./types.js";

const defaultExcludes = [
  ".git/**", "node_modules/**", "dist/**", "build/**", "coverage/**", ".next/**",
  "vendor/**", "target/**", ".venv/**", "venv/**", "__pycache__/**", ".security-guard/**"
];

export interface DiscoveredFiles {
  root: string;
  files: string[];
  skipped: SkippedPath[];
}

export async function discoverFiles(rootInput: string, excludes: string[] = []): Promise<DiscoveredFiles> {
  const root = await realpath(path.resolve(rootInput));
  const files: string[] = [];
  const skipped: SkippedPath[] = [];
  const patterns = [...defaultExcludes, ...excludes];

  async function visit(directory: string): Promise<void> {
    const entries = await readdir(directory, { withFileTypes: true });
    entries.sort((left, right) => left.name.localeCompare(right.name));
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = path.relative(root, absolute).split(path.sep).join("/");
      if (matchesAny(relative, patterns)) {
        skipped.push({ path: relative, reason: "excluded" });
        continue;
      }
      const stat = await lstat(absolute);
      if (stat.isSymbolicLink()) {
        skipped.push({ path: relative, reason: "symbolic link not followed" });
        continue;
      }
      if (stat.isDirectory()) {
        await visit(absolute);
      } else if (stat.isFile()) {
        files.push(relative);
      }
    }
  }

  await visit(root);
  return { root, files, skipped };
}
