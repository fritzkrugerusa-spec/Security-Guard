import { readFile } from "node:fs/promises";
import path from "node:path";
import type { ProjectProfile } from "../../security-core/src/types.js";

const extensionLanguages: Record<string, string> = {
  ".ts": "TypeScript", ".tsx": "TypeScript", ".js": "JavaScript", ".jsx": "JavaScript",
  ".py": "Python", ".rs": "Rust", ".go": "Go", ".java": "Java", ".kt": "Kotlin",
  ".php": "PHP", ".cs": "C#", ".rb": "Ruby", ".c": "C", ".h": "C/C++", ".cpp": "C++",
  ".swift": "Swift", ".sh": "Shell"
};

const manifestNames = new Set(["package.json", "pyproject.toml", "requirements.txt", "Cargo.toml", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "*.csproj"]);
const lockNames = new Set(["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum", "composer.lock", "packages.lock.json"]);

function add(set: Set<string>, value: string | undefined): void {
  if (value) set.add(value);
}

export async function detectProject(root: string, files: string[]): Promise<ProjectProfile> {
  const languages = new Set<string>();
  const manifests = new Set<string>();
  const lockfiles = new Set<string>();
  const infrastructure = new Set<string>();
  const ci = new Set<string>();
  const agents = new Set<string>();
  const frameworks = new Set<string>();

  for (const file of files) {
    const base = path.basename(file);
    add(languages, extensionLanguages[path.extname(file).toLowerCase()]);
    if (manifestNames.has(base) || base.endsWith(".csproj")) manifests.add(file);
    if (lockNames.has(base)) lockfiles.add(file);
    if (base === "Dockerfile" || base.startsWith("Dockerfile.") || /compose.*\.ya?ml$/i.test(base)) infrastructure.add(file);
    if (file.startsWith(".github/workflows/")) ci.add("GitHub Actions");
    if (file === ".gitlab-ci.yml") ci.add("GitLab CI");
    if (/\.tf$/i.test(file) || /(^|\/)k8s?\//i.test(file) || /(^|\/)kubernetes\//i.test(file)) infrastructure.add(file);
    if (/^(\.agents|\.claude|\.cursor|\.github|\.gemini|\.opencode|\.cline)\/skills\//.test(file)) agents.add(file.split("/")[0] ?? file);
    if (/mcp.*\.json$/i.test(base) || file === ".mcp.json") agents.add("MCP");
  }

  const packageFile = files.find((file) => file === "package.json");
  let monorepo = files.some((file) => /^(pnpm-workspace\.yaml|lerna\.json|nx\.json|turbo\.json)$/.test(file));
  if (packageFile) {
    try {
      const parsed = JSON.parse(await readFile(path.join(root, packageFile), "utf8")) as Record<string, unknown>;
      monorepo ||= parsed["workspaces"] !== undefined;
      const dependencies = { ...(parsed["dependencies"] as Record<string, unknown> | undefined), ...(parsed["devDependencies"] as Record<string, unknown> | undefined) };
      for (const [dependency, framework] of [["next", "Next.js"], ["react", "React"], ["express", "Express"], ["fastify", "Fastify"], ["@nestjs/core", "NestJS"], ["vue", "Vue"], ["svelte", "Svelte"]] as const) {
        if (dependencies[dependency] !== undefined) frameworks.add(framework);
      }
    } catch {
      // Malformed manifests are reported by dedicated rules; detection remains best effort.
    }
  }

  return {
    root,
    languages: [...languages].sort(), frameworks: [...frameworks].sort(), manifests: [...manifests].sort(),
    lockfiles: [...lockfiles].sort(), infrastructure: [...infrastructure].sort(), ci: [...ci].sort(),
    agents: [...agents].sort(), monorepo
  };
}
