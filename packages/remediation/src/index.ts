import type { Finding } from "../../security-core/src/types.js";

export interface RemediationPlan {
  findingId: string;
  status: "proposed";
  summary: string;
  automaticPatchAvailable: false;
  reason: string;
  verification: string;
}

export function proposeRemediation(finding: Finding): RemediationPlan {
  return {
    findingId: finding.id,
    status: "proposed",
    summary: finding.remediation,
    automaticPatchAvailable: false,
    reason: "Security Guard 0.1 does not apply generic security rewrites because authentication, authorization, cryptography, and dependency changes require project-specific review.",
    verification: `Rerun ${finding.source} and add a regression test that exercises the vulnerable boundary.`
  };
}
