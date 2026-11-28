export const severities = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof severities)[number];
export type Confidence = "high" | "medium" | "low";
export type FindingState = "confirmed" | "potential" | "unverified-hypothesis";
export type VerificationStatus = "not-verified" | "proposed" | "applied" | "verified" | "failed" | "partially-verified";

export interface Location {
  path: string;
  line?: number;
  column?: number;
}

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  state: FindingState;
  cwe?: string;
  owasp?: string[];
  advisoryIds?: string[];
  component: string;
  location?: Location;
  evidence: string;
  risk: string;
  remediation: string;
  verification: VerificationStatus;
  source: string;
  fingerprint: string;
}

export interface SkippedPath {
  path: string;
  reason: string;
}

export interface ScannerStatus {
  name: string;
  available: boolean;
  version?: string;
  status: "completed" | "unavailable" | "failed" | "skipped";
  detail?: string;
}

export interface Dependency {
  ecosystem: string;
  name: string;
  version: string;
  direct: boolean;
  manifest: string;
  license?: string;
  integrity?: string;
}

export interface ProjectProfile {
  root: string;
  languages: string[];
  frameworks: string[];
  manifests: string[];
  lockfiles: string[];
  infrastructure: string[];
  ci: string[];
  agents: string[];
  monorepo: boolean;
}

export interface ScanMetadata {
  startedAt: string;
  completedAt: string;
  profile: string;
  root: string;
  online: boolean;
  changedFiles: boolean;
  filesDiscovered: number;
  filesSelected: number;
  categories: string[];
  databaseFreshness?: Record<string, string>;
  limitations: string[];
}

export interface ScanResult {
  schemaVersion: "1.0.0";
  metadata: ScanMetadata;
  project: ProjectProfile;
  findings: Finding[];
  dependencies: Dependency[];
  skipped: SkippedPath[];
  scanners: ScannerStatus[];
  errors: string[];
}

export interface ScanOptions {
  root: string;
  profile: "quick" | "standard" | "deep" | "offline" | "online";
  online: boolean;
  changedFiles?: string[];
  excludes: string[];
  maxFileBytes: number;
  categories?: string[];
}
