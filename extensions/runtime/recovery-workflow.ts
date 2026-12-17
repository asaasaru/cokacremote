import type {
  BackendHealthRecord,
  BackendHealthStatus,
  BackendId,
} from "./backend-health.js";

export interface RecoveryStep {
  id: string;
  description: string;
  requiresHuman: boolean;
  preferredExecutor?: BackendId;
}

export interface RecoveryPlan {
  backend: BackendId;
  status: BackendHealthStatus;
  automaticFallbackAllowed: boolean;
  retryAutomatically: boolean;
  steps: RecoveryStep[];
}

export class RecoveryWorkflow {
  plan(record: BackendHealthRecord): RecoveryPlan {
    if (record.status === "POLICY_DENIED") {
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: false,
        retryAutomatically: false,
        steps: [
          {
            id: "stop",
            description: "Stop execution. Do not bypass a policy denial with another backend.",
            requiresHuman: false,
          },
          {
            id: "new-approval",
            description: "Require a new bounded plan or human approval if broader scope is genuinely needed.",
            requiresHuman: true,
          },
        ],
      };
    }

    if (record.status === "AUTH_REQUIRED") {
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: true,
        retryAutomatically: false,
        steps: [
          {
            id: "fallback",
            description: "Continue eligible work through another healthy backend.",
            requiresHuman: false,
          },
          {
            id: "operator-login",
            description: "Use an approved Remote Desktop session only to surface the provider login UI; credentials and MFA remain human-entered.",
            requiresHuman: true,
            preferredExecutor: "remote_desktop",
          },
          {
            id: "canary",
            description: "After login, verify AgentCore status and run the CPAA canary before restoring the provider.",
            requiresHuman: false,
            preferredExecutor: "agentcore.native",
          },
        ],
      };
    }

    if (record.status === "SUBSCRIPTION_REQUIRED") {
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: true,
        retryAutomatically: false,
        steps: [
          {
            id: "disable-provider",
            description: "Keep this provider disabled until a human explicitly confirms subscription restoration.",
            requiresHuman: false,
          },
          {
            id: "fallback",
            description: "Route work to AgentCore native, TV bridge, or approved Remote Desktop according to task type.",
            requiresHuman: false,
          },
        ],
      };
    }

    if (record.status === "RATE_LIMITED") {
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: true,
        retryAutomatically: true,
        steps: [
          {
            id: "fallback",
            description: "Use another healthy backend while the rate-limit circuit is open.",
            requiresHuman: false,
          },
          {
            id: "half-open",
            description: "Allow one health/canary attempt after retryAfter before closing the circuit.",
            requiresHuman: false,
          },
        ],
      };
    }

    if (record.status === "UNAVAILABLE") {
      const agentcore = record.backend.startsWith("agentcore.");
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: true,
        retryAutomatically: true,
        steps: [
          {
            id: "fallback",
            description: "Use another healthy backend within the already-approved task scope.",
            requiresHuman: false,
          },
          ...(agentcore
            ? [{
                id: "repair-agentcore",
                description: "If AgentCore itself is unavailable, use approved Remote Desktop only for bootstrap/repair, then return to AgentCore.",
                requiresHuman: false,
                preferredExecutor: "remote_desktop" as const,
              }, {
                id: "canary",
                description: "Run AgentCore status and CPAA canary before restoring normal routing.",
                requiresHuman: false,
                preferredExecutor: "agentcore.native" as const,
              }]
            : []),
        ],
      };
    }

    if (record.status === "REPAIRING") {
      return {
        backend: record.backend,
        status: record.status,
        automaticFallbackAllowed: true,
        retryAutomatically: false,
        steps: [{
          id: "fallback",
          description: "Keep the repairing backend out of normal routing and use another eligible backend.",
          requiresHuman: false,
        }],
      };
    }

    return {
      backend: record.backend,
      status: record.status,
      automaticFallbackAllowed: record.status === "DEGRADED",
      retryAutomatically: record.status === "DEGRADED",
      steps: [],
    };
  }
}

export type PermissionFailureCategory =
  | "actual_permission_denied"
  | "project_registration_error"
  | "executable_registration_error"
  | "approval_missing"
  | "approval_expired_or_revoked"
  | "approval_scope_mismatch"
  | "broker_worker_contract_mismatch"
  | "executable_path_or_digest_mismatch"
  | "live_build_canonical_drift"
  | "provider_permission_mismatch"
  | "conflicting_internal_policy"
  | "os_security_boundary";

export interface FailureClassification {
  category: PermissionFailureCategory;
  isSecurityBoundary: boolean;
  selfRecoverable: boolean;
  delegableToCpaaAgy: boolean;
  preferredExecutor: BackendId | "human";
  remediation: string;
}

const FAILURE_RULES: Array<{
  pattern: RegExp;
  result: FailureClassification;
}> = [
  {
    pattern: /approved executable requires (?:pinned path and digest|configured absolute path)|approved executable digest mismatch/i,
    result: {
      category: "executable_path_or_digest_mismatch",
      isSecurityBoundary: false,
      selfRecoverable: false,
      delegableToCpaaAgy: true,
      preferredExecutor: "agentcore.antigravity",
      remediation: "Verify pinned executable path/SHA-256 via sync_otp_pins.py and align Server->Broker->Worker nativeBinding contract.",
    },
  },
  {
    pattern: /not registered in otp_executable_paths|readiness unknown.*otp_executable_paths/i,
    result: {
      category: "executable_registration_error",
      isSecurityBoundary: false,
      selfRecoverable: false,
      delegableToCpaaAgy: true,
      preferredExecutor: "agentcore.antigravity",
      remediation: "Register verified executable path and SHA-256 in otp-executable-pins.<os>.json via sync_otp_pins.py --apply.",
    },
  },
  {
    pattern: /no native device for approved project root|project (?:is )?not registered|unknown project/i,
    result: {
      category: "project_registration_error",
      isSecurityBoundary: false,
      selfRecoverable: false,
      delegableToCpaaAgy: true,
      preferredExecutor: "agentcore.antigravity",
      remediation: "Check registered project root and device registration in agentcore-broker.json.",
    },
  },
  {
    pattern: /requires (?:human|scoped) otp|approval_required|approvalRequestId/i,
    result: {
      category: "approval_missing",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "Request scoped human OTP approval (reuse active matching grant if available).",
    },
  },
  {
    // Bare "expired"/"revoked" is not an approval failure: provider tokens,
    // sessions, signed URLs and certificates expire routinely and stay
    // self-recoverable. Match only when the expiry is tied to an approval,
    // grant or OTP context. (Word boundaries keep "expired otpWriteApproval"
    // on the broker-contract rule below instead of shadowing it here.)
    pattern: /(?:approval|capability grant|grant)[^.]{0,40}?(?:expired|revoked)|(?:expired|revoked)[^.]{0,40}?\b(?:approval|grant)\b|\botp\b[^.]{0,30}?expired|expired[^.]{0,30}?\botp\b/i,
    result: {
      category: "approval_expired_or_revoked",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "Request a fresh scoped approval because the previous grant expired or was revoked.",
    },
  },
  {
    // "does not cover" / "target changed" are generic English (test coverage,
    // build tools); require an approval/scope context on either side.
    pattern: /(?:approval|grant|scope)[^.]{0,40}?does not cover|does not cover[^.]{0,40}?\b(?:approval|scope|capability|grant)\b|requires exact argv|approval scope differs|scope_changed|exceeds requested approval scope|(?:approval|scope)[^.]{0,30}?target changed|target changed[^.]{0,30}?\b(?:approval|scope)\b/i,
    result: {
      category: "approval_scope_mismatch",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "Align request path/argv/target with approved scope or request a new scoped approval.",
    },
  },
  {
    pattern: /invalid or expired otpWriteApproval|executable not enabled|nativeBinding/i,
    result: {
      category: "broker_worker_contract_mismatch",
      isSecurityBoundary: false,
      selfRecoverable: false,
      delegableToCpaaAgy: true,
      preferredExecutor: "agentcore.antigravity",
      remediation: "Inspect Server->Broker->Worker approval payload serialization and release manifest parity.",
    },
  },
  {
    pattern: /release (?:id |version |manifest )?mismatch|manifestDigest|buildTag|stale build|build (?:is )?stale/i,
    result: {
      category: "live_build_canonical_drift",
      isSecurityBoundary: false,
      selfRecoverable: true,
      delegableToCpaaAgy: true,
      preferredExecutor: "agentcore.native",
      remediation: "Rebuild canonical dist/container and run deploy_native.py --reconcile --target all.",
    },
  },
  {
    // A bare mention of "provider" is not a permission failure: generic
    // program errors (timeouts, 5xx, provider SDK/init failures) routinely
    // contain the word and must stay self-recoverable. Match only when the
    // provider reference carries a permission/eligibility context, or the
    // message is a principal-policy denial. A bare "principal" is likewise
    // generic (finance amounts, Kerberos/AWS SDK principals), so principal
    // matching is anchored to the exact principal-policy denial phrases.
    pattern: /principal (?:capability denied|policy revoked|protected|sensitive path|path traversal|exec isolation)|(?:project|path) outside principal root|registered principal must use|subject.*not.*eligible|provider(?:\s+label)?\s+(?:mismatch|must match|not eligible|permission)|provider.*(?:permission denied|not eligible|label mismatch)/i,
    result: {
      category: "provider_permission_mismatch",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "Check principal-policy.json for subject capability and root boundaries.",
    },
  },
  {
    // Bare "sandbox" is not a boundary event (sandbox mode/paths are routine);
    // require a denial context around it. Errno tokens stay as-is.
    pattern: /operation not permitted|eacces|eperm|read-only file system|sandbox[^.]{0,40}?(?:denied|blocked|violation|escape|forbidden|not permitted)|(?:denied|blocked|forbidden)[^.]{0,40}?sandbox/i,
    result: {
      category: "os_security_boundary",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "OS/sandbox security boundary enforced; do not bypass. Escalate to operator.",
    },
  },
];

export function classifyExecutionFailure(errorMessage: string, errorCode?: string): FailureClassification {
  const combined = `${errorCode ?? ""} ${errorMessage}`.trim();
  for (const rule of FAILURE_RULES) {
    if (rule.pattern.test(combined)) {
      return rule.result;
    }
  }
  // Bare "policy" is generic (retry/CORS/password/cache policies); only a
  // policy tied to a denial counts as an actual permission denial.
  if (/denied|forbidden|unauthorized|policy[^.]{0,40}?(?:denied|denial|violation)|(?:denied|blocked) by[^.]{0,30}?policy/i.test(combined)) {
    return {
      category: "actual_permission_denied",
      isSecurityBoundary: true,
      selfRecoverable: false,
      delegableToCpaaAgy: false,
      preferredExecutor: "human",
      remediation: "Actual policy/permission denial; stop and surface exact required scope to operator.",
    };
  }
  return {
    category: "conflicting_internal_policy",
    isSecurityBoundary: false,
    selfRecoverable: true,
    delegableToCpaaAgy: true,
    preferredExecutor: "agentcore.antigravity",
    remediation: "Analyze root cause across Server, Broker, and Worker; delegate fix via CPAA/AGY if self-recovery fails.",
  };
}

export interface RfmWorkOrder {
  rfmVersion: "coka-rfm-v1";
  originalTaskId: string;
  originalGoal: string;
  failedStage: string;
  errorReceipt: {
    requestId?: string;
    errorCode?: string;
    errorMessage: string;
  };
  classification: FailureClassification;
  rootCauseHypothesis: string;
  remediationPlan: string;
  targetScope: {
    projectId: string;
    projectRoot: string;
    targetPaths: string[];
  };
  existingApprovalIds: string[];
  requiredVerification: string[];
  rollbackPlan: string;
  resumePoint: string;
  requiresExplicitApproval: true;
}

export function buildRfmWorkOrder(input: {
  originalTaskId: string;
  originalGoal: string;
  failedStage: string;
  requestId?: string;
  errorCode?: string;
  errorMessage: string;
  projectId: string;
  projectRoot: string;
  targetPaths?: string[];
  existingApprovalIds?: string[];
  requiredVerification?: string[];
  resumePoint: string;
}): RfmWorkOrder {
  const classification = classifyExecutionFailure(input.errorMessage, input.errorCode);
  return {
    rfmVersion: "coka-rfm-v1",
    originalTaskId: input.originalTaskId,
    originalGoal: input.originalGoal,
    failedStage: input.failedStage,
    errorReceipt: {
      requestId: input.requestId,
      errorCode: input.errorCode,
      errorMessage: input.errorMessage,
    },
    classification,
    rootCauseHypothesis: `Classified as ${classification.category}: ${classification.remediation}`,
    remediationPlan: classification.remediation,
    targetScope: {
      projectId: input.projectId,
      projectRoot: input.projectRoot,
      targetPaths: input.targetPaths ?? [],
    },
    existingApprovalIds: input.existingApprovalIds ?? [],
    requiredVerification: input.requiredVerification ?? [
      "Run unit and E2E integration tests covering the failed path",
      "Verify live deployment parity and resume original task from checkpoint",
    ],
    rollbackPlan: "Revert touched files via Git diff/CAS backup and restore prior release manifest.",
    resumePoint: input.resumePoint,
    requiresExplicitApproval: true,
  };
}
