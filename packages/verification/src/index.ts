import type { Finding, ScanResult } from "../../security-core/src/types.js";

export interface VerificationResult {
  findingId: string;
  status: "verified" | "failed" | "partially-verified";
  detail: string;
}

export function verifyFinding(previous: Finding, current: ScanResult): VerificationResult {
  const exact = current.findings.find((finding) => finding.fingerprint === previous.fingerprint);
  if (exact) return { findingId: previous.id, status: "failed", detail: `The producing check still reports equivalent evidence as ${exact.id}.` };
  if (current.errors.length > 0) return { findingId: previous.id, status: "partially-verified", detail: `The finding was not reproduced, but ${current.errors.length} check(s) failed, so absence is not conclusive.` };
  const scannerName = previous.source.split(/[@ ]/)[0] ?? previous.source;
  const relevantFailed = current.scanners.find((scanner) => previous.source.toLowerCase().includes(scanner.name.toLowerCase()) && scanner.status !== "completed");
  if (relevantFailed) return { findingId: previous.id, status: "partially-verified", detail: `${scannerName} did not complete: ${relevantFailed.detail ?? relevantFailed.status}.` };
  return { findingId: previous.id, status: "verified", detail: "The same deterministic evidence was not reproduced and the current scan completed without operational errors." };
}
