# Quickstart

## Prerequisites

- Node.js 20 LTS or newer.
- npm 10 or newer.
- Git only for `--changed` scans.
- External scanners are optional and are never installed automatically.

## Build and test

```sh
npm ci --ignore-scripts
npm run check
```

The build produces `dist/packages/cli/src/bin.js`.

## Run without publishing

```sh
node dist/packages/cli/src/bin.js doctor
node dist/packages/cli/src/bin.js scan --root /path/to/project --profile offline
```

Create and test the same artifact npm would publish:

```sh
npm pack --ignore-scripts
mkdir /tmp/security-guard-smoke
cd /tmp/security-guard-smoke
npm init -y
npm install /path/to/security-guard-security-guard-0.1.0.tgz --ignore-scripts
npx security-guard --help
```

## Install the Agent Skill

Project-local installation keeps the skill in the repository's agent directory:

```sh
npx security-guard install --agent codex --project .
npx security-guard install --agent claude-code --project .
```

Use `--global` for the current user's documented agent directory. `--all` installs every verified adapter. Existing owned installations are backed up before update; unowned directories are never overwritten.

```sh
npx security-guard list --project .
npx security-guard doctor --root .
npx security-guard update --agent codex --project .
npx security-guard uninstall --agent codex --project .
```

## First scan

```sh
npx security-guard scan --profile standard --format markdown --output security-report.md
```

Standard scans remain offline unless `--online` is explicit or the repository policy explicitly enables it. Review skipped files, failed checks, unavailable scanners, freshness, and limitations alongside findings.
