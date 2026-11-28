import { access, readFile } from "node:fs/promises";

const required = [
  new URL("../dist/packages/cli/src/bin.js", import.meta.url),
  new URL("../skills/security-guard/SKILL.md", import.meta.url),
  new URL("../skills/security-guard/references/workflows.md", import.meta.url),
  new URL("../docs/RELEASE_PLAN.md", import.meta.url),
  new URL("../docs/PLUGIN_SDK.md", import.meta.url),
  new URL("../docs/GITHUB_SETUP.md", import.meta.url),
  new URL("../docs/LAUNCH_KIT.md", import.meta.url),
  new URL("../LICENSE", import.meta.url)
];
for (const file of required) await access(file);
const packageJson = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
if (packageJson.bin?.["security-guard"] !== "dist/packages/cli/src/bin.js") throw new Error("npm executable entry does not match the built CLI");
if (!packageJson.files?.includes("skills/")) throw new Error("skill assets are missing from npm files");
if (!packageJson.files?.includes("docs/")) throw new Error("documentation referenced by the README is missing from npm files");
if (!packageJson.exports?.["./plugin-sdk"] || !packageJson.exports?.["./types"] || !packageJson.exports?.["./rules"]) throw new Error("public SDK exports are incomplete");
process.stdout.write("Package contents and executable entry verified.\n");
