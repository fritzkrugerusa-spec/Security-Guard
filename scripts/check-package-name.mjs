import { readFile } from "node:fs/promises";

const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
const name = packageJson.name;
const response = await fetch(`https://registry.npmjs.org/${encodeURIComponent(name)}`, { headers: { accept: "application/json", "user-agent": "security-guard-name-check/0.1.0" }, signal: AbortSignal.timeout(10000) });
if (response.status === 404) {
  process.stdout.write(`${name} is not registered in the npm registry. This does not prove ownership of its scope; confirm scope access before publishing.\n`);
  process.exit(0);
}
if (!response.ok) throw new Error(`npm registry returned HTTP ${response.status}`);
const metadata = await response.json();
process.stderr.write(`${name} already exists (latest ${metadata["dist-tags"]?.latest ?? "unknown"}). Verify ownership and release intent before publishing.\n`);
process.exitCode = 1;
