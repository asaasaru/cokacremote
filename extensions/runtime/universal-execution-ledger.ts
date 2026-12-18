import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { buildRfmWorkOrder, classifyExecutionFailure } from "./recovery-workflow.js";

export type UniversalTaskStage =
  | "RECEIVED"
  | "PLANNING"
  | "PREFLIGHT"
  | "APPROVAL_REQUIRED"
  | "APPROVED"
  | "EXECUTING"
  | "VERIFYING"
  | "RECOVERING"
  | "COMPLETED"
  | "FAILED_OR_ACTION_REQUIRED";

export const UNIVERSAL_STAGE_LABELS: Record<UniversalTaskStage, string> = {
  RECEIVED: "접수",
  PLANNING: "계획 수립",
  PREFLIGHT: "사전검사",
  APPROVAL_REQUIRED: "승인 필요",
  APPROVED: "승인 완료",
  EXECUTING: "실행 중",
  VERIFYING: "검증 중",
  RECOVERING: "복구 중",
  COMPLETED: "완료",
  FAILED_OR_ACTION_REQUIRED: "실패 또는 사용자 조치 필요",
};

export interface ApprovalBindingRecord {
  approvalRequestId?: string;
  grantId?: string;
  scopeDigest?: string;
  planId?: string;
  planSha256?: string;
  executorId?: string;
  status: "pending" | "approved" | "denied" | "expired" | "revoked";
  boundAt: number;
  expiresAt?: number;
}

export interface ExecutionReceiptRecord {
  transportRequestId?: string;
  status: string;
  summary?: string;
  output?: string;
  changedPaths?: string[];
  facts?: string[];
  evidencePaths?: string[];
  testsPassed?: boolean;
  errorCode?: string;
  errorMessage?: string;
  uncertainExecution: boolean;
  recordedAt: number;
}

export interface VerificationReceiptRecord {
  receiptId: string;
  verifiedAt: number;
  verifierKind: "native_command" | "file_sha256" | "cpaa_verify" | "completion_gate" | "result_assertion";
  verifierRequestId?: string;
  expectedSha256?: string;
  observedSha256?: string;
  checksPassed: boolean;
  details: string;
}

export interface ActionableRemediationPacket {
  category: string;
  verifiedLocalCommand: string;
  operatorRegistrationProcedure: string;
  exactApprovalRequest: Record<string, unknown> | null;
  developmentWorkOrder: Record<string, unknown>;
  requiredCapabilitiesAndCriteria: {
    requiredCapabilities: string[];
    workType?: string;
    completionCriteria: string[];
  };
}

export interface UniversalTaskRecord {
  taskId: string;
  subjectId: string;
  projectId: string;
  workType?: string;
  goal?: string;
  idempotencyKey?: string;
  stage: UniversalTaskStage;
  stageLabel: string;
  cancelled?: boolean;
  executorId?: string;
  backend?: string;
  deviceId?: string;
  mode?: string;
  planId?: string;
  planSha256?: string;
  workflowId?: string;
  savedRequest?: Record<string, unknown>;
  approvalBinding?: ApprovalBindingRecord;
  transportRequestId?: string;
  executionReceipt?: ExecutionReceiptRecord;
  verificationReceipt?: VerificationReceiptRecord;
  canReportCompletion: boolean;
  remediation?: ActionableRemediationPacket;
  history: Array<{ stage: UniversalTaskStage; stageLabel: string; at: number; note?: string }>;
  createdAt: number;
  updatedAt: number;
}

interface PersistedLedgerState {
  version: 1;
  tasks: Record<string, UniversalTaskRecord>;
}

const TASK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/;
const MAX_STATE_BYTES = 4 * 1024 * 1024;
const MAX_TASKS = 1000;
const MAX_HISTORY = 32;

function taskStorageKey(subjectId: string, projectId: string, taskId: string): string {
  return createHash("sha256").update(JSON.stringify([subjectId, projectId, taskId])).digest("hex");
}

export function buildActionableRemediation(input: {
  taskId: string;
  projectId: string;
  projectRoot?: string;
  executorId?: string;
  workType?: string;
  capability?: string;
  errorCode?: string;
  errorMessage: string;
  requestId?: string;
  executable?: string;
}): ActionableRemediationPacket {
  const classification = classifyExecutionFailure(input.errorMessage, input.errorCode);
  const projectRoot = input.projectRoot || "/Users/vicmac/DevMac/connector";
  const workType = input.workType || "code_dev";
  const capability = input.capability || "host.exec";
  const executorId = input.executorId || "exec-mac-native";

  let verifiedLocalCommand = `python3 -B scripts/coka_executor_admin.py status --executor-id ${executorId}`;
  if (classification.category === "executable_registration_error" || classification.category === "executable_path_or_digest_mismatch") {
    verifiedLocalCommand = `python3 -B operations/coka_native_preflight.py --check-pins${input.executable ? ` --executable ${input.executable}` : ""}`;
  } else if (classification.category === "project_registration_error") {
    verifiedLocalCommand = `python3 -B runner/agentcore-local/mcp/agentcore/agentcore_local/project_registry.py validate --root ${projectRoot} --scope-root /Users/vicmac/DevMac --broker-config agentcore-mac/local-config/agentcore-broker.json`;
  } else if (input.errorCode === "DEVICE_OFFLINE_PENDING") {
    verifiedLocalCommand = `python3 -B scripts/coka_executor_admin.py status`;
  }

  // A live worker/project mismatch is not missing operator approval. Do not
  // recommend resetting the registry or granting the broader advertised root.
  const rootMismatch = input.errorMessage.startsWith("WORKER_PROJECT_ROOT_MISMATCH:");
  let operatorRegistrationProcedure = "Inspect existing executor approval and live worker registration; no automatic authority changes.";
  if (rootMismatch) {
    operatorRegistrationProcedure = "Operator: align the worker's exact project ID and root with the already approved narrow scope; preserve existing parent/sibling registrations. Re-read live worker registration and retry preflight only. Do not grant the broader root.";
  } else if (input.errorCode === "DEVICE_OFFLINE_PENDING") {
    operatorRegistrationProcedure = "Verify device connectivity and exact worker project ID/root against the existing executor registration; do not bootstrap defaults or submit another approval.";
  } else if (input.errorCode === "CAPABILITY_EXTENSION_REQUIRED" || input.errorCode === "CAPABILITY_OR_WORKTYPE_UNREGISTERED") {
    operatorRegistrationProcedure = `python3 -B scripts/coka_executor_admin.py add-capability --executor-id ${executorId} --work-types ${workType} --capabilities ${capability}`;
  } else if (classification.category === "project_registration_error" || input.errorCode === "PROJECT_SCOPE_UNREGISTERED") {
    operatorRegistrationProcedure = `python3 -B scripts/coka_executor_admin.py add-project --executor-id ${executorId} --project-id ${input.projectId} --root ${projectRoot} --kind git`;
  } else if (input.errorCode === "EXECUTOR_REVOKED" || input.errorCode === "EXECUTOR_EXPIRED") {
    operatorRegistrationProcedure = `python3 -B scripts/coka_executor_admin.py register --executor-id ${executorId} --device-id vicMac.local --platform macos --backend agentcore.native`;
  }

  const needsApproval =
    classification.category === "approval_missing" ||
    classification.category === "approval_expired_or_revoked" ||
    classification.category === "approval_scope_mismatch";
  const exactApprovalRequest = needsApproval
    ? {
        tool: "execution_approve",
        taskId: input.taskId,
        projectId: input.projectId,
        executorId,
        requestBatchScope: {
          capability,
          path: projectRoot,
          reason: `${input.projectId} ${workType} 실행 승인 요청`,
        },
      }
    : null;

  const workOrder = buildRfmWorkOrder({
    originalTaskId: input.taskId,
    originalGoal: `${input.projectId} ${workType} 범용 실행 복구/확장`,
    failedStage: input.errorCode || classification.category,
    requestId: input.requestId,
    errorCode: input.errorCode,
    errorMessage: input.errorMessage,
    projectId: input.projectId,
    projectRoot,
    resumePoint: `task:${input.taskId}`,
  });

  return {
    category: classification.category,
    verifiedLocalCommand,
    operatorRegistrationProcedure,
    exactApprovalRequest,
    developmentWorkOrder: workOrder as unknown as Record<string, unknown>,
    requiredCapabilitiesAndCriteria: {
      requiredCapabilities: [capability],
      workType,
      completionCriteria: [
        "실행기 활성 등록 및 프로젝트/기능 범위 충족 확인",
        "필요 시 정식 사용자 승인 연결 (execution_approve)",
        "실제 실행 영수증 및 검증 통과 확인 (execution_verify -> canReportCompletion=true)",
      ],
    },
  };
}

export class UniversalExecutionLedger {
  private state: PersistedLedgerState;

  constructor(private readonly stateFilePath?: string) {
    this.state = this.load();
  }

  private emptyState(): PersistedLedgerState {
    return { version: 1, tasks: Object.create(null) };
  }

  private load(): PersistedLedgerState {
    if (!this.stateFilePath) return this.emptyState();
    const dir = path.dirname(this.stateFilePath);
    if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) {
      throw new Error("Universal ledger directory must not be a symbolic link");
    }
    if (!existsSync(this.stateFilePath)) return this.emptyState();
    const stats = lstatSync(this.stateFilePath);
    if (!stats.isFile() || stats.isSymbolicLink() || (stats.mode & 0o077) !== 0 || stats.size > MAX_STATE_BYTES) {
      throw new Error(`Unsafe universal ledger file: ${this.stateFilePath}`);
    }
    const parsed = JSON.parse(readFileSync(this.stateFilePath, "utf8")) as PersistedLedgerState;
    if (!parsed || parsed.version !== 1 || typeof parsed.tasks !== "object") {
      throw new Error("Invalid universal ledger state format");
    }
    return parsed;
  }

  private save(): void {
    if (!this.stateFilePath) return;
    const entries = Object.entries(this.state.tasks);
    if (entries.length > MAX_TASKS) {
      const sorted = entries.sort(([, a], [, b]) => a.updatedAt - b.updatedAt);
      for (const [key, rec] of sorted) {
        if (Object.keys(this.state.tasks).length <= MAX_TASKS) break;
        if (rec.stage === "COMPLETED" || rec.stage === "FAILED_OR_ACTION_REQUIRED") {
          delete this.state.tasks[key];
        }
      }
    }
    const dir = path.dirname(this.stateFilePath);
    if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) {
      throw new Error("Universal ledger directory must not be a symbolic link");
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmp = `${this.stateFilePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      writeFileSync(tmp, `${JSON.stringify(this.state, null, 2)}\n`, {
        encoding: "utf8",
        flag: "wx",
        mode: 0o600,
      });
      renameSync(tmp, this.stateFilePath);
    } catch (error) {
      try {
        unlinkSync(tmp);
      } catch {
        // ignore cleanup failure
      }
      throw error;
    }
  }

  private static computeCompletionFlag(record: UniversalTaskRecord): boolean {
    return (
      record.stage === "COMPLETED" &&
      !record.cancelled &&
      record.verificationReceipt?.checksPassed === true &&
      record.executionReceipt?.status === "completed" &&
      record.executionReceipt.uncertainExecution === false
    );
  }

  upsertTask(
    input: {
      taskId: string;
      subjectId: string;
      projectId: string;
      workType?: string;
      goal?: string;
      idempotencyKey?: string;
      stage: UniversalTaskStage;
      executorId?: string;
      backend?: string;
      deviceId?: string;
      mode?: string;
      planId?: string;
      planSha256?: string;
      workflowId?: string;
      savedRequest?: Record<string, unknown>;
      note?: string;
    },
    now = Date.now(),
  ): UniversalTaskRecord {
    if (!TASK_ID_RE.test(input.taskId)) {
      throw new Error(`Invalid universal taskId: ${input.taskId}`);
    }
    const key = taskStorageKey(input.subjectId, input.projectId, input.taskId);
    const existing = this.state.tasks[key];
    const stageLabel = UNIVERSAL_STAGE_LABELS[input.stage];
    const nextHistory = existing
      ? [...existing.history.slice(-(MAX_HISTORY - 1)), { stage: input.stage, stageLabel, at: now, ...(input.note ? { note: input.note } : {}) }]
      : [{ stage: input.stage, stageLabel, at: now, ...(input.note ? { note: input.note } : {}) }];

    const record: UniversalTaskRecord = {
      ...(existing ?? {}),
      taskId: input.taskId,
      subjectId: input.subjectId,
      projectId: input.projectId,
      workType: input.workType ?? existing?.workType,
      goal: input.goal ?? existing?.goal,
      idempotencyKey: input.idempotencyKey ?? existing?.idempotencyKey,
      stage: input.stage,
      stageLabel,
      executorId: input.executorId ?? existing?.executorId,
      backend: input.backend ?? existing?.backend,
      deviceId: input.deviceId ?? existing?.deviceId,
      mode: input.mode ?? existing?.mode,
      planId: input.planId ?? existing?.planId,
      planSha256: input.planSha256 ?? existing?.planSha256,
      workflowId: input.workflowId ?? existing?.workflowId,
      savedRequest: input.savedRequest ?? existing?.savedRequest,
      canReportCompletion: false,
      history: nextHistory,
      createdAt: existing?.createdAt ?? now,
      updatedAt: now,
    };
    record.canReportCompletion = UniversalExecutionLedger.computeCompletionFlag(record);
    this.state.tasks[key] = record;
    this.save();
    return structuredClone(record);
  }

  getByTaskId(subjectId: string, taskId: string, projectId?: string): UniversalTaskRecord | undefined {
    if (projectId) {
      const rec = this.state.tasks[taskStorageKey(subjectId, projectId, taskId)];
      return rec ? structuredClone(rec) : undefined;
    }
    const found = Object.values(this.state.tasks).find(
      (r) => r.subjectId === subjectId && r.taskId === taskId,
    );
    return found ? structuredClone(found) : undefined;
  }

  findByRequestId(subjectId: string, requestId: string): UniversalTaskRecord | undefined {
    const found = Object.values(this.state.tasks).find(
      (r) => r.subjectId === subjectId && r.transportRequestId === requestId,
    );
    return found ? structuredClone(found) : undefined;
  }

  findByApprovalRequestId(subjectId: string, approvalRequestId: string): UniversalTaskRecord | undefined {
    const found = Object.values(this.state.tasks).find(
      (r) => r.subjectId === subjectId && r.approvalBinding?.approvalRequestId === approvalRequestId,
    );
    return found ? structuredClone(found) : undefined;
  }

  /** No inferred association when several tasks share an approval. */
  findUniqueNativeTaskForApproval(subjectId: string, approvalRequestId: string): UniversalTaskRecord | undefined {
    const matches = Object.values(this.state.tasks).filter(r => r.subjectId === subjectId &&
      r.approvalBinding?.approvalRequestId === approvalRequestId);
    return matches.length === 1 && matches[0]?.savedRequest?.kind === "native" ? structuredClone(matches[0]) : undefined;
  }

  uniqueReleaseBinding(subject:string,id:string,transport:string,approval:string) {
    const matches=Object.values(this.state.tasks).filter(t=>t.subjectId===subject &&
      (t.transportRequestId===transport || t.approvalBinding?.approvalRequestId===approval));
    return matches.length===1 && matches[0]?.taskId===id;
  }

  verifyRetainedDeployment(owner:string,id:string,transport:string,tag:string,now:number) {
    const key=taskStorageKey(owner,"connector",id);
    const prev=this.state.tasks[key];
    if(!prev || prev.cancelled || prev.transportRequestId!==transport || prev.verificationReceipt)
      throw Error("retained release task changed");
    const row:UniversalTaskRecord={...prev,stage:"COMPLETED",stageLabel:UNIVERSAL_STAGE_LABELS.COMPLETED,
      executionReceipt:{transportRequestId:transport,status:"completed",testsPassed:true,
        summary:"Retained deployment: "+tag,uncertainExecution:false,recordedAt:now},
      verificationReceipt:{receiptId:randomUUID(),verifiedAt:now,verifierKind:"result_assertion",
        checksPassed:true,details:"Matched private CDH receipt and subject-bound retained release "+tag},
      history:[...prev.history.slice(-(MAX_HISTORY-1)),{stage:"COMPLETED",stageLabel:UNIVERSAL_STAGE_LABELS.COMPLETED,at:now,note:"verified retained deployment"}],updatedAt:now};
    row.canReportCompletion=UniversalExecutionLedger.computeCompletionFlag(row);
    this.state.tasks[key]=row;
    try{this.save();}catch(err){this.state.tasks[key]=prev;throw err;}
    return structuredClone(row);
  }

  checkDuplicate(
    subjectId: string,
    projectId: string,
    idempotencyKey?: string,
  ): { duplicate: boolean; record?: UniversalTaskRecord } {
    if (!idempotencyKey) return { duplicate: false };
    const found = Object.values(this.state.tasks).find(
      (r) =>
        r.subjectId === subjectId &&
        r.projectId === projectId &&
        r.idempotencyKey === idempotencyKey &&
        !r.cancelled &&
        (r.stage === "EXECUTING" ||
          r.stage === "VERIFYING" ||
          r.stage === "COMPLETED" ||
          r.executionReceipt?.uncertainExecution === true),
    );
    return found ? { duplicate: true, record: structuredClone(found) } : { duplicate: false };
  }

  bindApproval(
    subjectId: string,
    projectId: string,
    taskId: string,
    binding: ApprovalBindingRecord,
    now = Date.now(),
  ): UniversalTaskRecord {
    const key = taskStorageKey(subjectId, projectId, taskId);
    const existing = this.state.tasks[key];
    if (!existing) throw new Error(`Unknown universal task: ${taskId}`);
    const stage: UniversalTaskStage =
      binding.status === "approved"
        ? "APPROVED"
        : binding.status === "pending"
          ? "APPROVAL_REQUIRED"
          : "FAILED_OR_ACTION_REQUIRED";
    const stageLabel = UNIVERSAL_STAGE_LABELS[stage];
    const updated: UniversalTaskRecord = {
      ...existing,
      approvalBinding: binding,
      stage,
      stageLabel,
      canReportCompletion: false,
      history: [...existing.history.slice(-(MAX_HISTORY - 1)), { stage, stageLabel, at: now, note: `approval:${binding.status}` }],
      updatedAt: now,
    };
    this.state.tasks[key] = updated;
    this.save();
    return structuredClone(updated);
  }

  recordExecutionReceipt(
    subjectId: string,
    projectId: string,
    taskId: string,
    receipt: ExecutionReceiptRecord,
    remediation?: ActionableRemediationPacket,
    now = Date.now(),
  ): UniversalTaskRecord {
    const key = taskStorageKey(subjectId, projectId, taskId);
    const existing = this.state.tasks[key];
    if (!existing) throw new Error(`Unknown universal task: ${taskId}`);
    let stage: UniversalTaskStage = existing.stage;
    if (existing.cancelled || receipt.status === "cancelled") {
      stage = "FAILED_OR_ACTION_REQUIRED";
    } else if (receipt.status === "queued" || receipt.status === "leased") {
      stage = "EXECUTING";
    } else if (receipt.status === "completed" && receipt.testsPassed !== false && !receipt.errorCode) {
      stage = existing.verificationReceipt?.checksPassed ? "COMPLETED" : "VERIFYING";
    } else if (receipt.status === "failed" || receipt.status === "blocked" || receipt.testsPassed === false || receipt.errorCode) {
      stage = "RECOVERING";
    }
    const stageLabel = UNIVERSAL_STAGE_LABELS[stage];
    const updated: UniversalTaskRecord = {
      ...existing,
      transportRequestId: receipt.transportRequestId ?? existing.transportRequestId,
      executionReceipt: receipt,
      remediation: remediation ?? existing.remediation,
      stage,
      stageLabel,
      cancelled: existing.cancelled || receipt.status === "cancelled",
      history: [...existing.history.slice(-(MAX_HISTORY - 1)), { stage, stageLabel, at: now, note: `exec:${receipt.status}` }],
      updatedAt: now,
    };
    updated.canReportCompletion = UniversalExecutionLedger.computeCompletionFlag(updated);
    this.state.tasks[key] = updated;
    this.save();
    return structuredClone(updated);
  }

  recordVerification(
    subjectId: string,
    projectId: string,
    taskId: string,
    verification: Omit<VerificationReceiptRecord, "receiptId">,
    remediation?: ActionableRemediationPacket,
    now = Date.now(),
  ): UniversalTaskRecord {
    const key = taskStorageKey(subjectId, projectId, taskId);
    const existing = this.state.tasks[key];
    if (!existing) throw new Error(`Unknown universal task: ${taskId}`);
    const receipt: VerificationReceiptRecord = {
      ...verification,
      receiptId: randomUUID(),
    };
    const stage: UniversalTaskStage = receipt.checksPassed ? "COMPLETED" : "RECOVERING";
    const stageLabel = UNIVERSAL_STAGE_LABELS[stage];
    const updated: UniversalTaskRecord = {
      ...existing,
      verificationReceipt: receipt,
      remediation: receipt.checksPassed ? undefined : (remediation ?? existing.remediation),
      stage,
      stageLabel,
      history: [...existing.history.slice(-(MAX_HISTORY - 1)), { stage, stageLabel, at: now, note: `verify:${receipt.checksPassed}` }],
      updatedAt: now,
    };
    updated.canReportCompletion = UniversalExecutionLedger.computeCompletionFlag(updated);
    this.state.tasks[key] = updated;
    this.save();
    return structuredClone(updated);
  }

  markCancelled(
    subjectId: string,
    projectId: string,
    taskId: string,
    reason = "cancelled_by_caller",
    now = Date.now(),
  ): UniversalTaskRecord {
    const key = taskStorageKey(subjectId, projectId, taskId);
    const existing = this.state.tasks[key];
    if (!existing) throw new Error(`Unknown universal task: ${taskId}`);
    const stage: UniversalTaskStage = "FAILED_OR_ACTION_REQUIRED";
    const stageLabel = UNIVERSAL_STAGE_LABELS[stage];
    const updated: UniversalTaskRecord = {
      ...existing,
      cancelled: true,
      stage,
      stageLabel,
      canReportCompletion: false,
      history: [...existing.history.slice(-(MAX_HISTORY - 1)), { stage, stageLabel, at: now, note: `CANCELLED:${reason}` }],
      updatedAt: now,
    };
    this.state.tasks[key] = updated;
    this.save();
    return structuredClone(updated);
  }

  markFailedWithRemediation(
    subjectId: string,
    projectId: string,
    taskId: string,
    remediation: ActionableRemediationPacket,
    stage: "RECOVERING" | "FAILED_OR_ACTION_REQUIRED" = "FAILED_OR_ACTION_REQUIRED",
    now = Date.now(),
  ): UniversalTaskRecord {
    const key = taskStorageKey(subjectId, projectId, taskId);
    const existing = this.state.tasks[key];
    if (!existing) throw new Error(`Unknown universal task: ${taskId}`);
    const stageLabel = UNIVERSAL_STAGE_LABELS[stage];
    const updated: UniversalTaskRecord = {
      ...existing,
      remediation,
      stage,
      stageLabel,
      canReportCompletion: false,
      history: [...existing.history.slice(-(MAX_HISTORY - 1)), { stage, stageLabel, at: now, note: remediation.category }],
      updatedAt: now,
    };
    this.state.tasks[key] = updated;
    this.save();
    return structuredClone(updated);
  }
}
