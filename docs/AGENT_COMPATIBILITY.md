# Agent compatibility

Verified on 2026-11-28 against each vendor's official documentation. “Format verified” means the vendor documents `SKILL.md` discovery; it does not claim end-to-end testing in every proprietary client.

| Agent | Project location | User location | Status |
| --- | --- | --- | --- |
| Claude Code | `.claude/skills/security-guard` | `~/.claude/skills/security-guard` | Format and locations verified |
| OpenAI Codex | `.agents/skills/security-guard` | `~/.agents/skills/security-guard` | Format and locations verified |
| Cursor | `.cursor/skills/security-guard` | `~/.cursor/skills/security-guard` | Format and locations verified |
| GitHub Copilot | `.github/skills/security-guard` | `~/.copilot/skills/security-guard` | Format and locations verified |
| Gemini CLI | `.gemini/skills/security-guard` | `~/.gemini/skills/security-guard` | Format and locations verified |
| OpenCode | `.opencode/skills/security-guard` | `~/.config/opencode/skills/security-guard` | Format and locations verified |
| Cline | `.cline/skills/security-guard` | `~/.cline/skills/security-guard` | Format and locations verified |
| Windsurf | — | — | Not claimed: no current official Agent Skills location was found |

Sources: [Agent Skills specification](https://agentskills.io/specification), [Claude Code](https://code.claude.com/docs/en/skills), [OpenAI skills](https://developers.openai.com/plugins/build/skills), [Cursor](https://cursor.com/docs/skills), [GitHub Copilot](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-skills), [Gemini CLI](https://geminicli.com/docs/cli/skills/), [OpenCode](https://opencode.ai/docs/skills/), and [Cline](https://docs.cline.bot/customization/skills).

Security Guard's installer uses agent-native directories rather than assuming that one compatibility alias is visible on every surface. The shared canonical source remains `skills/security-guard/` in this repository.
