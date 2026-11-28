#!/usr/bin/env node
import { access, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createInterface } from "node:readline/promises";
import { Command, Option } from "commander";
import { agentAdapters, destinationFor, detectAgents, getAgent, type AgentAdapter } from "../../agent-adapters/src/index.js";
import { installSkill, installationStatus, uninstallSkill } from "../../skill-installer/src/index.js";
import { detectScanner, runHistoryScanner, scannerDescriptors } from "../../scanner-adapters/src/external.js";
import { writeAtomic } from "../../security-core/src/io.js";
import type { Finding, ScanResult } from "../../security-core/src/types.js";
import { createBaseline, loadPolicy, meetsThreshold } from "../../policy-engine/src/index.js";
import { cyclonedxSbom, renderReport, spdxSbom, type ReportFormat } from "../../reporting/src/index.js";
import { proposeRemediation } from "../../remediation/src/index.js";
import { verifyFinding } from "../../verification/src/index.js";
import { runScan } from "./scan.js";

const version = "0.1.0";
const exitCodes = { ok: 0, findings: 1, operational: 2, unsupported: 3 } as const;

interface InstallOptions { agent?: string; all?: boolean; global?: boolean; yes?: boolean; project: string }
interface ScanCliOptions {
  root: string; profile: "quick" | "standard" | "deep" | "offline" | "online"; online?: boolean; offline?: boolean;
  format: ReportFormat; output?: string; changed?: boolean; base?: string; baseline?: string; scanner: string[]; policy?: string; maxFileBytes: string;
}

async function exists(candidate: string): Promise<boolean> { try { await access(candidate); return true; } catch { return false; } }

async function findPackageRoot(): Promise<string> {
  let current = path.dirname(fileURLToPath(import.meta.url));
  for (let depth = 0; depth < 8; depth += 1) {
    if (await exists(path.join(current, "skills", "security-guard", "SKILL.md"))) return current;
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error("Packaged skill assets are missing; reinstall Security Guard or verify the npm tarball.");
}

async function confirm(message: string, assumeYes: boolean): Promise<boolean> {
  if (assumeYes) return true;
  if (!process.stdin.isTTY || !process.stdout.isTTY) return false;
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  try { return /^(?:y|yes)$/i.test((await prompt.question(`${message} [y/N] `)).trim()); }
  finally { prompt.close(); }
}

async function selectAgents(options: InstallOptions): Promise<AgentAdapter[]> {
  if (options.all) return agentAdapters;
  if (options.agent) return [getAgent(options.agent)];
  const detected = await detectAgents(options.project);
  if (detected.length === 1 && detected[0]) return [detected[0].adapter];
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(`Agent selection is required. Use --agent <id> or --all. Supported: ${agentAdapters.map((item) => item.id).join(", ")}`);
  const prompt = createInterface({ input: process.stdin, output: process.stdout });
  try {
    process.stdout.write(`${agentAdapters.map((adapter, index) => `${index + 1}. ${adapter.displayName} (${adapter.id})`).join("\n")}\n`);
    const answer = (await prompt.question("Select an agent number: ")).trim();
    const selected = agentAdapters[Number(answer) - 1];
    if (!selected) throw new Error("Invalid agent selection");
    return [selected];
  } finally { prompt.close(); }
}

async function installCommand(options: InstallOptions, updating = false): Promise<void> {
  const root = await findPackageRoot();
  const source = path.join(root, "skills", "security-guard");
  const adapters = await selectAgents(options);
  for (const adapter of adapters) {
    const destination = destinationFor(adapter, options.project, Boolean(options.global));
    const status = await installationStatus(destination);
    if (updating && !status.installed) { process.stdout.write(`${adapter.displayName}: not installed, skipped\n`); continue; }
    let overwrite = false;
    if (status.installed) {
      if (!status.owned) throw new Error(`${adapter.displayName}: existing destination is not owned by Security Guard: ${destination}`);
      const approved = await confirm(`${adapter.displayName}: back up and replace ${destination}?`, Boolean(options.yes));
      if (!approved) throw new Error("Overwrite was not confirmed");
      overwrite = true;
    }
    const result = await installSkill(source, destination, { version, overwrite });
    process.stdout.write(`${adapter.displayName}: installed ${result.files} files at ${result.destination}${result.backup ? ` (backup: ${result.backup})` : ""}\n`);
  }
}

async function uninstallCommand(options: InstallOptions & { force?: boolean }): Promise<void> {
  const adapters = await selectAgents(options);
  for (const adapter of adapters) {
    const destination = destinationFor(adapter, options.project, Boolean(options.global));
    const approved = await confirm(`${adapter.displayName}: uninstall from ${destination}? The directory will be moved to a recovery path.`, Boolean(options.yes));
    if (!approved) throw new Error("Uninstall was not confirmed");
    const result = await uninstallSkill(destination, { force: Boolean(options.force) });
    process.stdout.write(`${adapter.displayName}: uninstalled; recoverable at ${result.recoveryPath}\n`);
  }
}

function validateFormat(value: string): ReportFormat {
  if (!["terminal", "json", "markdown", "html", "sarif"].includes(value)) throw new Error(`Unknown report format: ${value}`);
  return value as ReportFormat;
}

function scannerCollector(value: string, previous: string[]): string[] { return [...previous, value]; }

function addScanOptions(command: Command): Command {
  return command
    .option("-r, --root <path>", "repository root", process.cwd())
    .addOption(new Option("--profile <profile>", "scan profile").choices(["quick", "standard", "deep", "offline", "online"]).default("standard"))
    .option("--online", "authorize package metadata queries and scanners that may access the network")
    .option("--offline", "prohibit network checks")
    .addOption(new Option("-f, --format <format>", "report format").choices(["terminal", "json", "markdown", "html", "sarif"]).default("terminal"))
    .option("-o, --output <file>", "write the report atomically to a file")
    .option("--changed", "scan files changed from the comparison base")
    .option("--base <revision>", "Git comparison base for --changed")
    .option("--baseline <file>", "omit matching fingerprints from a reviewed version-1 baseline inside the root")
    .option("--scanner <id>", "run a configured external scanner (repeatable)", scannerCollector, [])
    .option("--policy <file>", "policy path relative to the root")
    .option("--max-file-bytes <bytes>", "maximum individual file size", String(2 * 1024 * 1024));
}

async function executeScan(options: ScanCliOptions, categories?: string[], ci = false): Promise<{ result: ScanResult; thresholdMet: boolean }> {
  if (options.online && options.offline) throw new Error("--online and --offline are mutually exclusive");
  const maxFileBytes = Number(options.maxFileBytes);
  if (!Number.isSafeInteger(maxFileBytes) || maxFileBytes < 1024) throw new Error("--max-file-bytes must be an integer of at least 1024");
  const profile = options.offline ? "offline" : options.online ? "online" : options.profile;
  const { result, policy, suppressed } = await runScan({
    root: options.root,
    profile,
    online: options.offline ? false : Boolean(options.online || profile === "online"),
    scannerIds: options.scanner,
    maxFileBytes,
    ...(options.changed !== undefined ? { changed: options.changed } : {}),
    ...(options.base ? { base: options.base } : {}),
    ...(options.baseline ? { baselinePath: options.baseline } : {}),
    ...(options.policy ? { policyPath: options.policy } : {}),
    ...(categories ? { categories } : {})
  });
  const format = validateFormat(options.format);
  const report = renderReport(result, format);
  if (options.output) await writeAtomic(options.output, `${report}\n`);
  else process.stdout.write(`${report}\n`);
  if (suppressed > 0 && format === "terminal") process.stderr.write(`Suppressed by policy: ${suppressed}\n`);
  const thresholdMet = meetsThreshold(result.findings, policy.failOn);
  if (result.errors.length > 0 && ci) process.exitCode = exitCodes.operational;
  else if (thresholdMet) process.exitCode = exitCodes.findings;
  return { result, thresholdMet };
}

async function readScanReport(file: string): Promise<ScanResult> {
  const parsed = JSON.parse(await readFile(path.resolve(file), "utf8")) as ScanResult;
  if (parsed.schemaVersion !== "1.0.0" || !Array.isArray(parsed.findings)) throw new Error("Input is not a Security Guard 1.0 scan report");
  return parsed;
}

const program = new Command();
program.name("security-guard").description("Build fast. Ship securely.").version(version).showHelpAfterError();

program.command("install").description("Install the Security Guard Agent Skill")
  .option("--agent <id>", "agent adapter id").option("--all", "install for every verified agent")
  .option("--global", "install in the current user's agent directory").option("--yes", "confirm owned-file replacement")
  .option("--project <path>", "project root", process.cwd()).action((options: InstallOptions) => installCommand(options));

program.command("uninstall").description("Safely uninstall an owned skill installation")
  .option("--agent <id>", "agent adapter id").option("--all", "uninstall from every verified agent")
  .option("--global", "use the current user's agent directory").option("--yes", "confirm uninstall")
  .option("--force", "allow removal after installed files were modified").option("--project <path>", "project root", process.cwd())
  .action((options: InstallOptions & { force?: boolean }) => uninstallCommand(options));

program.command("update").description("Update an existing owned skill installation with backup and rollback")
  .option("--agent <id>", "agent adapter id").option("--all", "update every verified agent")
  .option("--global", "use the current user's agent directory").option("--yes", "confirm backup and replacement")
  .option("--project <path>", "project root", process.cwd()).action((options: InstallOptions) => installCommand(options, true));

program.command("list").description("List verified agent adapters and installation status")
  .option("--project <path>", "project root", process.cwd()).option("--global", "show global installation status")
  .action(async (options: { project: string; global?: boolean }) => {
    for (const adapter of agentAdapters) {
      const destination = destinationFor(adapter, options.project, Boolean(options.global));
      const status = await installationStatus(destination);
      process.stdout.write(`${adapter.id}\t${status.installed ? status.owned ? `installed ${status.version ?? "unknown"}${status.modified.length ? ` modified=${status.modified.length}` : ""}` : "occupied-unowned" : "not-installed"}\t${destination}\n`);
    }
  });

program.command("doctor").description("Check runtime, policy, agents, packaged assets, and external scanners")
  .option("--root <path>", "repository root", process.cwd()).option("--json", "machine-readable output")
  .action(async (options: { root: string; json?: boolean }) => {
    const [root, detected, policy, scanners] = await Promise.all([findPackageRoot(), detectAgents(options.root), loadPolicy(options.root), Promise.all(scannerDescriptors.map((descriptor) => detectScanner(descriptor, options.root)))]);
    const result = { ok: Number(process.versions.node.split(".")[0]) >= 20 && policy.errors.length === 0, version, node: process.version, packagedSkill: path.join(root, "skills", "security-guard"), detectedAgents: detected.map((item) => ({ id: item.adapter.id, reasons: item.reasons })), policyErrors: policy.errors, scanners };
    process.stdout.write(options.json ? `${JSON.stringify(result, null, 2)}\n` : [`Security Guard ${version}`, `Node ${process.version}: ${result.ok ? "ok" : "unsupported or policy errors"}`, `Packaged skill: ${result.packagedSkill}`, `Detected agents: ${result.detectedAgents.map((item) => item.id).join(", ") || "none"}`, `Policy errors: ${result.policyErrors.join("; ") || "none"}`, ...scanners.map((scanner) => `${scanner.name}: ${scanner.status}${scanner.version ? ` (${scanner.version})` : ""}`)].join("\n") + "\n");
    if (!result.ok) process.exitCode = exitCodes.operational;
  });

addScanOptions(program.command("scan").description("Run local-first security checks")).action(async (options: ScanCliOptions) => { await executeScan(options); });
addScanOptions(program.command("secrets").description("Scan for exposed secrets with redacted evidence")).action(async (options: ScanCliOptions) => { await executeScan(options, ["secrets"]); });
addScanOptions(program.command("deps").description("Inventory resolved dependencies and optionally query OSV")).action(async (options: ScanCliOptions) => { await executeScan(options, ["deps"]); });
addScanOptions(program.command("malware").description("Check resolved packages against authorized vulnerability/malicious-package intelligence")).action(async (options: ScanCliOptions) => { await executeScan(options, ["malware"]); });
addScanOptions(program.command("infra").description("Audit containers, IaC, and CI configuration")).action(async (options: ScanCliOptions) => { await executeScan(options, ["infra"]); });
addScanOptions(program.command("mcp").description("Audit MCP configuration without starting servers")).action(async (options: ScanCliOptions) => { await executeScan(options, ["mcp"]); });
addScanOptions(program.command("skills").description("Audit Agent Skills as untrusted instruction bundles")).action(async (options: ScanCliOptions) => { await executeScan(options, ["skills"]); });

program.command("history").description("Scan local Git history using Gitleaks when available")
  .option("--root <path>", "repository root", process.cwd())
  .addOption(new Option("--format <format>").choices(["terminal", "json", "markdown", "html", "sarif"]).default("terminal"))
  .option("--output <file>", "write the report atomically")
  .action(async (options: { root: string; format: ReportFormat; output?: string }) => {
    const [history, base] = await Promise.all([
      runHistoryScanner(path.resolve(options.root)),
      runScan({ root: options.root, profile: "deep", online: false, categories: ["history"] })
    ]);
    const report: ScanResult = {
      ...base.result,
      findings: history.findings,
      scanners: [history.status],
      errors: history.errors,
      metadata: { ...base.result.metadata, limitations: [...base.result.metadata.limitations, "Git history scanning uses Gitleaks with 100% report redaction; credentials are not validated."] }
    };
    const rendered = renderReport(report, validateFormat(options.format));
    if (options.output) await writeAtomic(options.output, `${rendered}\n`); else process.stdout.write(`${rendered}\n`);
    if (history.status.status === "unavailable") process.exitCode = exitCodes.unsupported;
    else if (history.status.status === "failed" || history.errors.length) process.exitCode = exitCodes.operational;
    else if (history.findings.some((finding) => ["critical", "high"].includes(finding.severity))) process.exitCode = exitCodes.findings;
  });

program.command("licenses").description("List licenses found in resolved lockfile metadata")
  .option("--root <path>", "repository root", process.cwd()).option("--format <format>", "json or terminal", "terminal")
  .action(async (options: { root: string; format: string }) => {
    const { result } = await runScan({ root: options.root, profile: "offline", online: false, categories: ["licenses"] });
    const rows = result.dependencies.map((dependency) => ({ ecosystem: dependency.ecosystem, name: dependency.name, version: dependency.version, license: dependency.license ?? "UNKNOWN", manifest: dependency.manifest }));
    process.stdout.write(options.format === "json" ? `${JSON.stringify(rows, null, 2)}\n` : `${rows.map((row) => `${row.ecosystem}\t${row.name}@${row.version}\t${row.license}\t${row.manifest}`).join("\n")}${rows.length ? "\n" : ""}`);
  });

program.command("fix").description("Create a reviewable remediation plan; never silently changes source")
  .argument("<finding-id>").requiredOption("--report <json>", "source JSON scan report").option("--dry-run", "retained for explicit planning", true)
  .action(async (findingId: string, options: { report: string }) => {
    const report = await readScanReport(options.report);
    const finding = report.findings.find((candidate) => candidate.id === findingId);
    if (!finding) throw new Error(`Finding not present in report: ${findingId}`);
    process.stdout.write(`${JSON.stringify(proposeRemediation(finding), null, 2)}\n`);
  });

program.command("verify").description("Rerun checks and verify that prior deterministic evidence is absent")
  .argument("<finding-id>").requiredOption("--report <json>", "previous JSON scan report").option("--root <path>", "repository root", process.cwd()).option("--online", "authorize online checks")
  .action(async (findingId: string, options: { report: string; root: string; online?: boolean }) => {
    const previous = await readScanReport(options.report);
    const finding = previous.findings.find((candidate) => candidate.id === findingId);
    if (!finding) throw new Error(`Finding not present in report: ${findingId}`);
    const { result } = await runScan({ root: options.root, profile: options.online ? "online" : "standard", online: Boolean(options.online) });
    const verification = verifyFinding(finding, result);
    process.stdout.write(`${JSON.stringify(verification, null, 2)}\n`);
    if (verification.status !== "verified") process.exitCode = exitCodes.findings;
  });

program.command("report").description("Render a JSON scan report in another format")
  .argument("<input>").addOption(new Option("--format <format>").choices(["terminal", "json", "markdown", "html", "sarif"]).default("terminal")).option("--output <file>")
  .action(async (input: string, options: { format: ReportFormat; output?: string }) => {
    const report = renderReport(await readScanReport(input), validateFormat(options.format));
    if (options.output) await writeAtomic(options.output, `${report}\n`); else process.stdout.write(`${report}\n`);
  });

program.command("baseline").description("Create a path-free fingerprint baseline for existing findings")
  .option("--root <path>", "repository root", process.cwd()).requiredOption("--output <file>", "baseline file to write")
  .requiredOption("--reason <text>", "review reason recorded in the baseline")
  .action(async (options: { root: string; output: string; reason: string }) => {
    const { result } = await runScan({ root: options.root, profile: "offline", online: false });
    const baseline = createBaseline(result.findings, options.reason);
    const resolvedRoot = path.resolve(options.root);
    const output = path.resolve(resolvedRoot, options.output);
    const relative = path.relative(resolvedRoot, output);
    if (relative.startsWith("..") || path.isAbsolute(relative)) throw new Error("baseline output must stay within the scan root");
    await writeAtomic(output, `${JSON.stringify(baseline, null, 2)}\n`);
    process.stdout.write(`Baseline wrote ${baseline.fingerprints.length} fingerprint(s) to ${output}. It contains no source paths or evidence.\n`);
  });

addScanOptions(program.command("ci").description("Run a policy threshold gate with predictable exit codes")).action(async (options: ScanCliOptions) => { await executeScan(options, undefined, true); });

program.command("sbom").description("Generate an SBOM from resolved lockfile versions")
  .option("--root <path>", "repository root", process.cwd()).addOption(new Option("--format <format>").choices(["cyclonedx", "spdx"]).default("cyclonedx")).option("--output <file>")
  .action(async (options: { root: string; format: "cyclonedx" | "spdx"; output?: string }) => {
    const { result } = await runScan({ root: options.root, profile: "offline", online: false, categories: ["deps"] });
    const value = options.format === "cyclonedx" ? cyclonedxSbom(result.dependencies) : spdxSbom(result.dependencies);
    if (options.output) await writeAtomic(options.output, `${value}\n`); else process.stdout.write(`${value}\n`);
  });

program.command("benchmark").description("Run and report a reproducible local scan timing; does not publish results")
  .option("--root <path>", "repository root", process.cwd()).option("--iterations <count>", "number of runs", "3")
  .action(async (options: { root: string; iterations: string }) => {
    const iterations = Number(options.iterations);
    if (!Number.isInteger(iterations) || iterations < 1 || iterations > 10) throw new Error("iterations must be between 1 and 10");
    const measurements: number[] = [];
    let files = 0;
    for (let index = 0; index < iterations; index += 1) {
      const start = performance.now();
      const { result } = await runScan({ root: options.root, profile: "offline", online: false });
      measurements.push(Math.round((performance.now() - start) * 100) / 100);
      files = result.metadata.filesSelected;
    }
    process.stdout.write(`${JSON.stringify({ methodology: "offline standard scan, warm process, wall-clock milliseconds", node: process.version, platform: `${process.platform}-${process.arch}`, iterations, measurementsMs: measurements, filesSelected: files, note: "Timing is not a security-quality or coverage metric." }, null, 2)}\n`);
  });

program.parseAsync(process.argv).catch((error: unknown) => {
  process.stderr.write(`security-guard: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exitCode = exitCodes.operational;
});
