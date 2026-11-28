import { createHash } from "node:crypto";

export function stableHash(value: string, length = 24): string {
  return createHash("sha256").update(value, "utf8").digest("hex").slice(0, length);
}

export function findingId(ruleId: string, path: string, line: number, evidence: string): string {
  return `SG-${stableHash(`${ruleId}\0${path}\0${line}\0${evidence}`, 16).toUpperCase()}`;
}
