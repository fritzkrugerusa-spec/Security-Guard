import { readFile, access } from "node:fs/promises";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { parse } from "yaml";

describe("canonical Agent Skill", () => {
  it("follows the required Agent Skills frontmatter and packages referenced resources", async () => {
    const root = path.resolve("skills", "security-guard");
    const content = await readFile(path.join(root, "SKILL.md"), "utf8");
    const match = /^---\n([\s\S]+?)\n---\n([\s\S]*)$/.exec(content);
    expect(match).not.toBeNull();
    const metadata = parse(match?.[1] ?? "") as Record<string, unknown>;
    expect(metadata["name"]).toBe("security-guard");
    expect(String(metadata["name"])).toMatch(/^[a-z0-9]+(?:-[a-z0-9]+)*$/);
    expect(String(metadata["description"]).length).toBeGreaterThan(20);
    expect(String(metadata["description"]).length).toBeLessThanOrEqual(1024);
    expect(String(metadata["license"])).toBe("MIT");
    expect((match?.[2] ?? "").length).toBeLessThan(5000);
    for (const resource of ["workflows.md", "finding-model.md", "ai-mcp-skills.md", "scanner-safety.md", "secure-coding.md"]) {
      await expect(access(path.join(root, "references", resource))).resolves.toBeUndefined();
    }
  });

  it("publishes a valid skills.sh repository grouping", async () => {
    const config = JSON.parse(await readFile(path.resolve("skills.sh.json"), "utf8")) as {
      $schema?: string;
      groupings?: Array<{ title?: string; skills?: string[] }>;
    };
    expect(config.$schema).toBe("https://skills.sh/schemas/skills.sh.schema.json");
    expect(config.groupings?.some((group) => group.title === "Security" && group.skills?.includes("security-guard"))).toBe(true);
  });
});
