import { mkdir, mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { runRules } from "../packages/rules-engine/src/index.js";
import { builtinRules } from "../packages/rules-engine/src/builtin.js";
import { validateRule } from "../packages/rules-engine/src/schema.js";

describe("rules engine", () => {
  it("detects an explicit TLS verification bypass", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-rules-"));
    const unsafeTls = ["const agent = { rejectUnauthorized", ": false };\n"].join("");
    await writeFile(path.join(root, "client.ts"), unsafeTls);
    const result = await runRules(root, ["client.ts"], 4096);
    expect(result.findings.some((finding) => finding.ruleId === "SG-TLS-001" && finding.state === "confirmed")).toBe(true);
  });

  it("does not report parameterized SQL", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-secure-"));
    const parameterizedQuery = ["await db.query('select * from users where id = $1'", ", [id]);\n"].join("");
    await writeFile(path.join(root, "db.ts"), parameterizedQuery);
    const result = await runRules(root, ["db.ts"], 4096);
    expect(result.findings.some((finding) => finding.ruleId === "SG-INJECTION-001")).toBe(false);
  });

  it("ships only schema-valid built-in rules", () => {
    expect(builtinRules.flatMap(validateRule)).toEqual([]);
    expect(new Set(builtinRules.map((rule) => rule.id)).size).toBe(builtinRules.length);
  });

  it("detects high-risk Kubernetes and GitHub Actions permissions", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-infra-"));
    await writeFile(path.join(root, "deployment.yaml"), "spec:\n  hostNetwork: true\n");
    await writeFile(path.join(root, "workflow.yml"), "permissions: write-all\n");
    const result = await runRules(root, ["deployment.yaml", "workflow.yml"], 4096, ["infra"]);
    expect(result.findings.some((finding) => finding.ruleId === "SG-K8S-001")).toBe(true);
    expect(result.findings.some((finding) => finding.ruleId === "SG-CI-001")).toBe(false);

    await writeFile(path.join(root, ".github-workflow.yml"), "permissions: write-all\n");
    const githubResult = await runRules(root, [".github-workflow.yml"], 4096, ["infra"]);
    expect(githubResult.findings.some((finding) => finding.ruleId === "SG-CI-001")).toBe(false);
  });

  it("detects workflow command injection only inside the workflow directory", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-ci-"));
    const directory = path.join(root, ".github", "workflows");
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, "review.yml"), "permissions: write-all\nsteps:\n  - run: echo ${{ github.event.issue.title }}\n");
    const result = await runRules(root, [".github/workflows/review.yml"], 4096, ["infra"]);
    expect(result.findings.some((finding) => finding.ruleId === "SG-CI-001")).toBe(true);
    expect(result.findings.some((finding) => finding.ruleId === "SG-CI-003")).toBe(true);
  });

  it("recognizes a safer pinned action and restrictive Kubernetes context", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-infra-safe-"));
    const directory = path.join(root, ".github", "workflows");
    await mkdir(directory, { recursive: true });
    await writeFile(path.join(directory, "ci.yml"), "permissions: read-all\nsteps:\n  - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567\n");
    await writeFile(path.join(root, "deployment.yaml"), "securityContext:\n  allowPrivilegeEscalation: false\n  runAsNonRoot: true\n");
    const result = await runRules(root, [".github/workflows/ci.yml", "deployment.yaml"], 4096, ["infra"]);
    expect(result.findings).toEqual([]);
  });

  it("redacts inline MCP credentials from evidence", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "security-guard-mcp-"));
    const value = "do-not-leak-this-token";
    await writeFile(path.join(root, ".mcp.json"), JSON.stringify({ servers: { demo: { token: value } } }));
    const result = await runRules(root, [".mcp.json"], 4096, ["mcp"]);
    const finding = result.findings.find((item) => item.ruleId === "SG-AI-003");
    expect(finding).toBeDefined();
    expect(finding?.evidence).toContain("[REDACTED]");
    expect(JSON.stringify(finding)).not.toContain(value);
  });
});
