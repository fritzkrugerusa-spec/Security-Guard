import { access } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

export type AgentId = "codex" | "claude-code" | "cursor" | "github-copilot" | "gemini-cli" | "opencode" | "cline";

export interface AgentAdapter {
  id: AgentId;
  displayName: string;
  projectSkillsDirectory: string;
  globalSkillsDirectory: (home: string) => string;
  documentation: string;
  verifiedAt: string;
}

export const agentAdapters: AgentAdapter[] = [
  { id: "codex", displayName: "OpenAI Codex", projectSkillsDirectory: ".agents/skills", globalSkillsDirectory: (home) => path.join(home, ".agents", "skills"), documentation: "https://developers.openai.com/plugins/build/skills", verifiedAt: "2026-11-28" },
  { id: "claude-code", displayName: "Claude Code", projectSkillsDirectory: ".claude/skills", globalSkillsDirectory: (home) => path.join(home, ".claude", "skills"), documentation: "https://code.claude.com/docs/en/skills", verifiedAt: "2026-11-28" },
  { id: "cursor", displayName: "Cursor", projectSkillsDirectory: ".cursor/skills", globalSkillsDirectory: (home) => path.join(home, ".cursor", "skills"), documentation: "https://cursor.com/docs/skills", verifiedAt: "2026-11-28" },
  { id: "github-copilot", displayName: "GitHub Copilot", projectSkillsDirectory: ".github/skills", globalSkillsDirectory: (home) => path.join(home, ".copilot", "skills"), documentation: "https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills", verifiedAt: "2026-11-28" },
  { id: "gemini-cli", displayName: "Gemini CLI", projectSkillsDirectory: ".gemini/skills", globalSkillsDirectory: (home) => path.join(home, ".gemini", "skills"), documentation: "https://geminicli.com/docs/cli/skills/", verifiedAt: "2026-11-28" },
  { id: "opencode", displayName: "OpenCode", projectSkillsDirectory: ".opencode/skills", globalSkillsDirectory: (home) => path.join(home, ".config", "opencode", "skills"), documentation: "https://opencode.ai/docs/skills/", verifiedAt: "2026-11-28" },
  { id: "cline", displayName: "Cline", projectSkillsDirectory: ".cline/skills", globalSkillsDirectory: (home) => path.join(home, ".cline", "skills"), documentation: "https://docs.cline.bot/customization/skills", verifiedAt: "2026-11-28" }
];

export function getAgent(id: string): AgentAdapter {
  const adapter = agentAdapters.find((candidate) => candidate.id === id);
  if (!adapter) throw new Error(`Unsupported or unverified agent '${id}'. Supported: ${agentAdapters.map((item) => item.id).join(", ")}`);
  return adapter;
}

export function destinationFor(adapter: AgentAdapter, root: string, global: boolean): string {
  const parent = global ? adapter.globalSkillsDirectory(os.homedir()) : path.join(path.resolve(root), adapter.projectSkillsDirectory);
  return path.join(parent, "security-guard");
}

async function exists(candidate: string): Promise<boolean> {
  try { await access(candidate); return true; } catch { return false; }
}

export async function detectAgents(root: string): Promise<Array<{ adapter: AgentAdapter; reasons: string[] }>> {
  const home = os.homedir();
  const detected: Array<{ adapter: AgentAdapter; reasons: string[] }> = [];
  for (const adapter of agentAdapters) {
    const reasons: string[] = [];
    const projectParent = path.join(path.resolve(root), adapter.projectSkillsDirectory.split("/")[0] ?? adapter.projectSkillsDirectory);
    const globalParent = path.dirname(adapter.globalSkillsDirectory(home));
    if (await exists(projectParent)) reasons.push(`project configuration ${path.relative(root, projectParent)}`);
    if (await exists(globalParent)) reasons.push(`user configuration ${globalParent}`);
    if (reasons.length) detected.push({ adapter, reasons });
  }
  return detected;
}
