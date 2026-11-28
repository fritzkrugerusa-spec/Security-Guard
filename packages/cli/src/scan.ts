import { runExecutable, runStructuredScanner, scanSecrets, scannerDescriptors } from "../../scanner-adapters/src/index.js";
import path from "node:path";
import { discoverFiles } from "../../security-core/src/files.js";
import type { Finding, ScanOptions, ScanResult, ScannerStatus } from "../../security-core/src/types.js";
import { detectProject } from "../../project-detection/src/index.js";
import { runRules } from "../../rules-engine/src/index.js";
import { applyBaseline, applySuppressions, loadBaseline, loadPolicy, type SecurityPolicy } from "../../policy-engine/src/index.js";
import { extractDependencies, queryOsv } from "../../vulnerability-intelligence/src/index.js";

export interface RunScanOptions extends Partial<Omit<ScanOptions, "root">> {
  root: string;
  policyPath?: string;
  scannerIds?: string[];
  changed?: boolean;
  base?: string;
  baselinePath?: string;
}

async function changedFiles(root: string, base?: string): Promise<{ files?: string[]; error?: string }> {
  const args = base ? ["diff", "--name-only", "--diff-filter=ACMRTUXB", `${base}...HEAD`] : ["diff", "--name-only", "--diff-filter=ACMRTUXB", "HEAD~1...HEAD"];
  try {
    const result = await runExecutable("git", args, { cwd: root, timeoutMs: 10_000, maxOutputBytes: 2 * 1024 * 1024 });
    if (result.exitCode !== 0) return { error: `Unable to determine changed files: ${result.stderr.trim().slice(0, 300) || `git exited ${result.exitCode}`}` };
    return { files: result.stdout.split(/\r?\n/).map((value) => value.trim().replace(/\\/g, "/")).filter(Boolean) };
  } catch (error) {
    return { error: `Unable to determine changed files: ${error instanceof Error ? error.message : String(error)}` };
  }
}

export async function runScan(input: RunScanOptions): Promise<{ result: ScanResult; policy: SecurityPolicy; suppressed: number }> {
  const startedAt = new Date().toISOString();
  const root = input.root;
  const loadedPolicy = await loadPolicy(root, input.policyPath);
  const policy = loadedPolicy.policy;
  const profile = input.profile ?? policy.profile;
  const online = input.online ?? (profile === "online" || policy.online);
  const maxFileBytes = input.maxFileBytes ?? 2 * 1024 * 1024;
  const excludes = [...policy.exclude, ...(input.excludes ?? [])];
  const discovered = await discoverFiles(root, excludes);
  const errors = [...loadedPolicy.errors];
  let selectedFiles = discovered.files;
  if (input.changed) {
    const changed = await changedFiles(discovered.root, input.base);
    if (changed.error) errors.push(changed.error);
    else selectedFiles = discovered.files.filter((file) => changed.files?.includes(file));
  }
  const project = await detectProject(discovered.root, discovered.files);
  const categories = input.categories;
  const runSecretChecks = !categories || categories.includes("secrets");
  const runDependencyChecks = !categories || categories.includes("deps") || categories.includes("malware") || categories.includes("licenses");
  const ruleCategories = categories?.filter((category) => !["secrets", "deps", "malware", "licenses"].includes(category));
  const [ruleOutput, secretOutput, dependencyOutput] = await Promise.all([
    runRules(discovered.root, selectedFiles, maxFileBytes, ruleCategories?.length ? ruleCategories : (categories ? [] : undefined)),
    runSecretChecks ? scanSecrets(discovered.root, selectedFiles, maxFileBytes) : Promise.resolve({ findings: [] as Finding[], skipped: [] }),
    runDependencyChecks ? extractDependencies(discovered.root, selectedFiles) : Promise.resolve({ dependencies: [], errors: [] })
  ]);
  const findings: Finding[] = [...ruleOutput.findings, ...secretOutput.findings];
  errors.push(...dependencyOutput.errors);
  const scanners: ScannerStatus[] = [{ name: "builtin", available: true, status: "completed", version: "0.1.0" }];
  const databaseFreshness: Record<string, string> = {};
  if (runDependencyChecks) {
    const osv = await queryOsv(dependencyOutput.dependencies, { online, cacheFile: path.join(discovered.root, ".security-guard", "cache", "osv-v1.json") });
    findings.push(...osv.findings);
    errors.push(...osv.errors.map((message) => `OSV: ${message}`));
    if (osv.checkedAt) databaseFreshness[osv.usedCache ? "OSV cache" : "OSV"] = osv.checkedAt;
    if (online) scanners.push({ name: "osv-api", available: osv.errors.length === 0, status: osv.errors.length === 0 ? "completed" : "failed", ...(osv.errors.length ? { detail: osv.errors.join("; ") } : {}) });
    else scanners.push({ name: "osv-cache", available: osv.usedCache, status: osv.usedCache ? "completed" : "skipped", detail: osv.usedCache ? (osv.stale ? "cached advisory data is older than 7 days" : "used cached advisory data") : "online checks were not authorized and no matching cache entries were available" });
    if (osv.stale) errors.push("OSV cache is older than 7 days");
  }
  const scannerIds = [...new Set([...(policy.scanners ?? []), ...(input.scannerIds ?? [])])].filter((id) => id !== "builtin");
  for (const id of scannerIds) {
    const descriptor = scannerDescriptors.find((candidate) => candidate.id === id);
    if (!descriptor) { scanners.push({ name: id, available: false, status: "failed", detail: "unknown scanner adapter" }); continue; }
    const output = await runStructuredScanner(descriptor, discovered.root, online);
    findings.push(...output.findings);
    scanners.push(output.status);
    errors.push(...output.errors.map((message) => `${id}: ${message}`));
  }
  const suppression = applySuppressions(findings, policy.suppressions);
  errors.push(...suppression.warnings);
  let finalFindings = suppression.findings;
  let baselined = 0;
  if (input.baselinePath) {
    const loadedBaseline = await loadBaseline(discovered.root, input.baselinePath);
    errors.push(...loadedBaseline.errors.map((message) => `Baseline: ${message}`));
    if (loadedBaseline.baseline) {
      const applied = applyBaseline(finalFindings, loadedBaseline.baseline);
      finalFindings = applied.findings;
      baselined = applied.baselined.length;
    }
  }
  const limitations = [
    "Built-in source rules are syntax-oriented heuristics; Semgrep or language-specific analyzers are required for deeper data flow and memory-safety coverage.",
    online ? "Online advisory coverage depends on source availability and successful requests." : "Online vulnerability and malicious-package intelligence was not queried.",
    "Business-logic and authorization flaws generally require human review and application-specific tests."
  ];
  if (baselined > 0) limitations.push(`Baseline omitted ${baselined} existing finding(s) from the active result; review the baseline reason and age.`);
  const result: ScanResult = {
    schemaVersion: "1.0.0",
    metadata: {
      startedAt, completedAt: new Date().toISOString(), profile, root: discovered.root, online,
      changedFiles: Boolean(input.changed), filesDiscovered: discovered.files.length, filesSelected: selectedFiles.length,
      categories: categories?.length ? [...categories] : ["all"],
      ...(Object.keys(databaseFreshness).length ? { databaseFreshness } : {}), limitations
    },
    project, findings: finalFindings.sort((left, right) => left.id.localeCompare(right.id)), dependencies: dependencyOutput.dependencies,
    skipped: [...discovered.skipped, ...ruleOutput.skipped, ...secretOutput.skipped], scanners, errors
  };
  return { result, policy, suppressed: suppression.suppressed.length };
}
