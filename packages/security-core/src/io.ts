import { randomBytes } from "node:crypto";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";

export async function writeAtomic(destination: string, content: string): Promise<void> {
  const absolute = path.resolve(destination);
  const parent = path.dirname(absolute);
  await mkdir(parent, { recursive: true });
  const temporary = path.join(parent, `.${path.basename(absolute)}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
  try {
    await writeFile(temporary, content, { encoding: "utf8", flag: "wx", mode: 0o600 });
    await rename(temporary, absolute);
  } finally {
    await rm(temporary, { force: true });
  }
}
