# GitHub repository setup

The archive is source-complete but intentionally does not invent an owner, npm scope, support address, popularity, or release evidence. Complete this checklist after creating the public repository and before announcing it.

## Required owner substitutions

1. Choose the final GitHub owner and repository name.
2. Replace every literal `OWNER/security-guard` and `@OWNER/security-guard` only after confirming the corresponding GitHub and npm ownership.
3. Add `repository`, `homepage`, and `bugs` fields to `package.json` with the real public URLs.
4. Replace the private security contact placeholder in `SECURITY.md` with an owner-controlled channel or enable GitHub private vulnerability reporting.
5. Run `rg -n 'OWNER|example\.com|invalid' --glob '!package-lock.json'` and review every remaining result rather than using a blind replacement.

## Recommended repository settings

- Description: `Local-first security toolkit and Agent Skill for code, dependencies, secrets, infrastructure, MCP, and AI agents.`
- Website: the real skills.sh page after it exists; otherwise leave it blank.
- Topics: `agent-skills`, `ai-agents`, `application-security`, `devsecops`, `mcp`, `security-scanner`, `sast`, `sbom`, `typescript`, `owasp`.
- Enable Issues, Discussions, private vulnerability reporting, dependency graph, Dependabot alerts, secret scanning, and push protection where the hosting plan supports them.
- Protect `main`: require pull requests, the complete CI matrix, resolved conversations, and no force pushes. Restrict the `npm-release` environment to maintainers.
- Configure npm trusted publishing for the real package and GitHub environment; do not add a long-lived npm token when OIDC is available.

## Verify the uploaded repository

Run these commands from a clean directory after the default branch is public:

```sh
git clone https://github.com/OWNER/security-guard.git
cd security-guard
npm ci --ignore-scripts
npm run check
npx skills add OWNER/security-guard --list
npx skills add OWNER/security-guard --skill security-guard -a codex -y
```

Then verify the installed `SKILL.md`, referenced resources, lock entry, `skills check`, and removal workflow. Test Claude Code or another agent separately before claiming end-to-end compatibility.

The repository layout and commands follow the official [`skills add` CLI reference](https://github.com/vercel-labs/skills/blob/main/docs/commands.md). The root `skills.sh.json` follows the official [repository-page customization schema](https://www.skills.sh/docs/customize); it affects catalog presentation, not installation behavior.

## First release

Publish a preview tag only after public Linux, macOS, and Windows jobs pass. Attach the npm tarball, GitHub source archive, checksums, release notes, and known limitations. Do not publish to npm or use the `latest` tag without explicit owner approval.
