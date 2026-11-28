import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { discoverFiles } from "../../security-core/src/files.js";
import type { Finding, ScannerStatus } from "../../security-core/src/types.js";
import { parseGitleaks, parseStructuredOutput, parseTrufflehog, type StructuredParser } from "./parsers.js";
import { runExecutable } from "./process.js";

export interface ScannerDescriptor {
  id: string;
  displayName: string;
  command: string;
  versionArgs: string[];
  license: string;
  parser: StructuredParser | "none";
  scanArgs?: (root: string) => string[];
  online?: boolean;
}

export const scannerDescriptors: ScannerDescriptor[] = [
  { id: "semgrep", displayName: "Semgrep", command: "semgrep", versionArgs: ["--version"], license: "LGPL-2.1-or-later (CLI; rules vary)", parser: "semgrep", online: true, scanArgs: (root) => ["scan", "--json", "--metrics", "off", "--config", "auto", root] },
  { id: "gitleaks", displayName: "Gitleaks", command: "gitleaks", versionArgs: ["version"], license: "MIT", parser: "gitleaks" },
  { id: "trufflehog", displayName: "TruffleHog", command: "trufflehog", versionArgs: ["--version"], license: "AGPL-3.0", parser: "trufflehog", scanArgs: (root) => ["filesystem", root, "--json", "--no-verification", "--no-update", "--max-symlink-depth=0"] },
  { id: "osv-scanner", displayName: "OSV-Scanner", command: "osv-scanner", versionArgs: ["--version"], license: "Apache-2.0", parser: "osv-scanner", online: true, scanArgs: (root) => ["scan", "--format", "json", root] },
  { id: "trivy", displayName: "Trivy", command: "trivy", versionArgs: ["--version"], license: "Apache-2.0", parser: "trivy", online: true, scanArgs: (root) => ["filesystem", "--format", "json", "--scanners", "vuln,misconfig,secret", "--quiet", root] },
  { id: "bandit", displayName: "Bandit", command: "bandit", versionArgs: ["--version"], license: "Apache-2.0", parser: "bandit", scanArgs: (root) => ["-r", root, "-f", "json", "-q"] },
  { id: "pip-audit", displayName: "pip-audit", command: "pip-audit", versionArgs: ["--version"], license: "Apache-2.0", parser: "pip-audit", online: true, scanArgs: () => ["--format", "json"] },
  { id: "npm-audit", displayName: "npm audit", command: "npm", versionArgs: ["--version"], license: "Artistic-2.0", parser: "npm-audit", online: true, scanArgs: () => ["audit", "--json", "--package-lock-only", "--ignore-scripts"] },
  { id: "cargo-audit", displayName: "cargo-audit", command: "cargo-audit", versionArgs: ["--version"], license: "Apache-2.0 OR MIT", parser: "cargo-audit", online: true, scanArgs: (root) => ["audit", "--json", "--file", path.join(root, "Cargo.lock")] },
  { id: "govulncheck", displayName: "govulncheck", command: "govulncheck", versionArgs: ["-version"], license: "BSD-3-Clause", parser: "none", online: true },
  { id: "checkov", displayName: "Checkov", command: "checkov", versionArgs: ["--version"], license: "Apache-2.0", parser: "checkov", scanArgs: (root) => ["--directory", root, "--output", "json", "--quiet", "--compact"] },
  { id: "syft", displayName: "Syft", command: "syft", versionArgs: ["version", "-o", "json"], license: "Apache-2.0", parser: "none" },
  { id: "grype", displayName: "Grype", command: "grype", versionArgs: ["version", "-o", "json"], license: "Apache-2.0", parser: "grype", online: true, scanArgs: (root) => [`dir:${root}`, "-o", "json"] },
  { id: "hadolint", displayName: "Hadolint", command: "hadolint", versionArgs: ["--version"], license: "GPL-3.0", parser: "hadolint" },
  { id: "shellcheck", displayName: "ShellCheck", command: "shellcheck", versionArgs: ["--version"], license: "GPL-3.0", parser: "shellcheck" }
];

export async function detectScanner(descriptor: ScannerDescriptor, cwd: string): Promise<ScannerStatus> {
  try {
    const result = await runExecutable(descriptor.command, descriptor.versionArgs, { cwd, timeoutMs: 5_000, maxOutputBytes: 64 * 1024 });
    if (result.timedOut) return { name: descriptor.id, available: false, status: "failed", detail: "version check timed out" };
    const version = `${result.stdout}\n${result.stderr}`.trim().split(/\r?\n/).find(Boolean)?.slice(0, 200);
    return { name: descriptor.id, available: result.exitCode === 0, status: result.exitCode === 0 ? "completed" : "failed", ...(version ? { version } : {}), ...(result.exitCode === 0 ? {} : { detail: `version check exited ${result.exitCode}` }) };
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    return { name: descriptor.id, available: false, status: code === "ENOENT" ? "unavailable" : "failed", detail: code === "ENOENT" ? "executable not found" : (error instanceof Error ? error.message : String(error)) };
  }
}

async function runGitleaks(descriptor: ScannerDescriptor, root: string, history: boolean): Promise<{ findings: Finding[]; status: ScannerStatus; errors: string[] }> {
  const availability = await detectScanner(descriptor, root);
  if (!availability.available) return { findings: [], status: availability, errors: [] };
  const temporary = await mkdtemp(path.join(os.tmpdir(), "security-guard-gitleaks-"));
  const report = path.join(temporary, "report.json");
  try {
    await writeFile(report, "[]", { encoding: "utf8", flag: "wx", mode: 0o600 });
    const args = [history ? "git" : "dir", root, "--report-format", "json", "--report-path", report, "--redact=100", "--no-banner", "--no-color", "--exit-code", "0", ...(history ? [] : ["--max-target-megabytes", "5"])];
    const result = await runExecutable(descriptor.command, args, { cwd: root, timeoutMs: history ? 180_000 : 120_000, maxOutputBytes: 2 * 1024 * 1024 });
    if (result.timedOut) return { findings: [], status: { ...availability, status: "failed", detail: "scan timed out" }, errors: ["gitleaks timed out"] };
    let body: unknown;
    try { body = JSON.parse(await readFile(report, "utf8")); }
    catch { return { findings: [], status: { ...availability, status: "failed", detail: "invalid JSON report" }, errors: [`gitleaks returned an invalid report (exit ${result.exitCode})`] }; }
    const findings = parseGitleaks(body, root, history ? "Gitleaks Git history" : "Gitleaks directory scan");
    return { findings, status: { ...availability, status: "completed", ...(result.exitCode === 0 ? {} : { detail: `scanner exit ${result.exitCode} with structured results` }) }, errors: [] };
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
}

async function lintFileArguments(descriptor: ScannerDescriptor, root: string): Promise<{ args: string[]; partial: boolean }> {
  const discovered = await discoverFiles(root);
  const matches = descriptor.id === "hadolint"
    ? discovered.files.filter((file) => /(^|\/)Dockerfile(?:\..+)?$/.test(file))
    : discovered.files.filter((file) => /\.(?:sh|bash|ksh)$/i.test(file));
  const selected = matches.slice(0, 500);
  return { args: descriptor.id === "hadolint" ? ["--format", "json", ...selected] : ["--format=json1", ...selected], partial: matches.length > selected.length };
}

export async function runStructuredScanner(descriptor: ScannerDescriptor, root: string, online: boolean): Promise<{ findings: Finding[]; status: ScannerStatus; errors: string[] }> {
  if (descriptor.parser === "gitleaks") return await runGitleaks(descriptor, root, false);
  const availability = await detectScanner(descriptor, root);
  if (!availability.available) return { findings: [], status: availability, errors: [] };
  if (descriptor.parser === "none") return { findings: [], status: { ...availability, status: "skipped", detail: "Executable detected; structured result adapter is not implemented" }, errors: [] };
  if (descriptor.online && !online) return { findings: [], status: { ...availability, status: "skipped", detail: "scanner may use network; rerun with --online" }, errors: [] };
  try {
    let args = descriptor.scanArgs?.(root);
    let partial = false;
    if (descriptor.parser === "hadolint" || descriptor.parser === "shellcheck") {
      const selected = await lintFileArguments(descriptor, root);
      args = selected.args;
      partial = selected.partial;
      if (args.length <= 2) return { findings: [], status: { ...availability, status: "completed", detail: "no matching files" }, errors: [] };
    }
    if (!args) return { findings: [], status: { ...availability, status: "skipped", detail: "scanner argument adapter is not implemented" }, errors: [] };
    const cwd = descriptor.parser === "cargo-audit" ? os.tmpdir() : root;
    const result = await runExecutable(descriptor.command, args, { cwd, timeoutMs: 120_000, maxOutputBytes: 25 * 1024 * 1024, env: { PIP_DISABLE_PIP_VERSION_CHECK: "1", TRIVY_DISABLE_VEX_NOTICE: "true" } });
    if (result.timedOut) return { findings: [], status: { ...availability, status: "failed", detail: "scan timed out" }, errors: [`${descriptor.id} timed out`] };
    if (result.truncated) return { findings: [], status: { ...availability, status: "failed", detail: "structured output exceeded limit" }, errors: [`${descriptor.id} output exceeded limit`] };
    let findings: Finding[];
    try {
      findings = descriptor.parser === "trufflehog"
        ? parseTrufflehog(result.stdout, root)
        : parseStructuredOutput(descriptor.parser, JSON.parse(result.stdout || "{}") as unknown, root);
    } catch {
      return { findings: [], status: { ...availability, status: "failed", detail: "invalid structured output" }, errors: [`${descriptor.id} returned invalid structured output (exit ${result.exitCode})`] };
    }
    const detailParts = [result.exitCode === 0 ? "" : `scanner exit ${result.exitCode} with structured results`, partial ? "limited to first 500 matching files" : ""].filter(Boolean);
    return { findings, status: { ...availability, status: "completed", ...(detailParts.length ? { detail: detailParts.join("; ") } : {}) }, errors: [] };
  } catch (error) {
    return { findings: [], status: { ...availability, status: "failed", detail: error instanceof Error ? error.message : String(error) }, errors: [error instanceof Error ? error.message : String(error)] };
  }
}

export async function runHistoryScanner(root: string): Promise<{ findings: Finding[]; status: ScannerStatus; errors: string[] }> {
  const descriptor = scannerDescriptors.find((candidate) => candidate.id === "gitleaks");
  if (!descriptor) return { findings: [], status: { name: "gitleaks", available: false, status: "failed", detail: "descriptor missing" }, errors: ["Gitleaks descriptor is unavailable"] };
  return await runGitleaks(descriptor, root, true);
}
