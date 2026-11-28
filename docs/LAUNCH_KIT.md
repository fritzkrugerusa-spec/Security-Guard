# Open-source launch kit

Security Guard should earn attention through useful evidence, not manufactured popularity. Replace every bracketed field, verify every claim against the tagged release, and read each community's current rules before posting.

## Positioning

Short description:

> Local-first security for AI-built applications, MCP servers, and Agent Skills—without an account or source upload.

One-sentence proof:

> Security Guard combines deterministic code/configuration rules, redacted secret scanning, resolved dependency intelligence, optional established scanners, policy gates, SBOMs, and fix verification in one open-source CLI and Agent Skill.

Avoid claims such as “complete protection,” “best scanner,” “zero false positives,” or “supports every agent.” Compatibility and coverage must link to current evidence.

## GitHub launch checklist

1. Finish `GITHUB_SETUP.md`, make the CI matrix public, and resolve every failing job.
2. Create a signed preview tag and a GitHub Release with checksums and known limitations.
3. Pin four issues: roadmap, help wanted rules, help wanted adapters, and benchmark corpus design.
4. Enable Discussions with `Announcements`, `Ideas`, `Q&A`, and `Show and tell` categories.
5. Add the recommended topics and a social preview generated from the real tagline, not fabricated metrics.
6. Publish one reproducible demo repository with a vulnerable branch and a fixed branch.

### GitHub Release draft

Title: `Security Guard [VERSION] — local-first security for AI agent workflows`

Body:

> Security Guard is an MIT-licensed CLI and Agent Skill for auditing application code, dependencies, secrets, infrastructure, MCP configuration, and Agent Skills.
>
> Install the skill:
>
> `npx skills add [OWNER]/security-guard --skill security-guard`
>
> This preview includes [VERIFIED FEATURES]. Online metadata checks are opt-in; the built-in client does not upload source code or discovered credentials.
>
> Verified in this release: [CI MATRIX], [TEST COUNT], [TARBALL SMOKE TEST], [SCANNER VERSION MATRIX].
>
> Known limitations: [LINK TO RELEASE-SPECIFIC LIMITATIONS]. Security Guard does not guarantee that an application is secure.

## Reddit draft

Choose one community whose rules permit project posts. Participate there before posting, disclose that you are the maintainer, and do not coordinate votes or duplicate the same post across many subreddits.

Title:

> I built an open-source, local-first security skill for AI coding agents—looking for adversarial feedback

Body:

> Hi—I am the maintainer of Security Guard, an MIT-licensed CLI and Agent Skill. I built it because AI coding workflows now combine application code, dependency metadata, MCP servers, tool permissions, and repository instructions, while many security tools cover only one of those boundaries.
>
> It runs offline by default, redacts secret findings, does not execute the scanned project, and can orchestrate optional tools such as Semgrep, Gitleaks, Trivy, and OSV-Scanner when explicitly selected.
>
> Install: `npx skills add [OWNER]/security-guard --skill security-guard`
>
> Repository: [URL]
>
> The current release is [STATUS], not a guarantee of security. The areas where feedback would help most are [TWO SPECIFIC QUESTIONS—FOR EXAMPLE FALSE POSITIVES AND WINDOWS INSTALLATION]. I will publish failures and limitations alongside fixes.

Before submitting, link directly to technical evidence, keep the post self-contained, and follow [Reddit's site-wide requirement](https://redditinc.com/policies/reddit-rules) to participate authentically and avoid spam or content manipulation.

## Show HN draft

Title:

> Show HN: Security Guard – local-first security checks for AI coding agents and MCP

Body:

> Security Guard is an MIT-licensed Agent Skill and TypeScript CLI that combines deterministic source/configuration rules, redacted secret scanning, resolved dependency checks, infrastructure/MCP audits, SARIF, and SBOM output.
>
> The design constraints are local-first operation, no execution of the target project, no automatic scanner installation, explicit online authorization, and evidence/confidence labels for every finding.
>
> Install: `npx skills add [OWNER]/security-guard --skill security-guard`
>
> I am especially interested in feedback on [SPECIFIC TECHNICAL TRADE-OFF] and reproducible false-positive/false-negative fixtures.

## Technical article outline

Use one concrete problem per article:

1. The trust boundary: how repository instructions and scanner output become indirect prompt-injection inputs.
2. A minimal vulnerable MCP configuration and why invoking a shell changes the threat model.
3. A deterministic finding with redacted evidence, followed by the proposed fix and scanner-backed verification.
4. What the rule cannot prove and how false positives are measured.
5. Reproduction commands and links to the exact rule, fixture, test, and release commit.

Publish the same core research in platform-native form rather than copying identical promotional text everywhere. Suitable channels may include a project blog, DEV Community, Hashnode, LinkedIn, Mastodon, or Bluesky; use only channels where the maintainer will answer questions.

## Sustainable adoption loop

- Measure install-to-first-scan completion, actionable findings, suppressions, repeat CI use, issue response time, and repeat contributors.
- Turn real user failures into regression fixtures and narrowly scoped issues.
- Thank contributors in release notes only after their contribution exists.
- Submit to skills.sh and curated open-source lists after the public repository is installable and their current submission requirements are met.
- Never buy stars, automate votes, fabricate testimonials, mass-message maintainers, or describe downloads and benchmark results that were not measured.

## Suggested launch sequence

- **Before launch:** public CI, clean install, demo repository, threat model, private vulnerability reporting, preview release.
- **Launch day:** GitHub Release and one technically relevant community post; respond to every substantive question.
- **Days 2–7:** publish the first technical deep dive, fix onboarding failures, and create real good-first issues from observed friction.
- **Weeks 2–4:** publish reproducible benchmark methodology/results, scanner compatibility updates, and a contributor-focused release.
