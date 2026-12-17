import {principalPolicyForSubject,principalCapabilityAdvice,PROTECTED_SUBJECTS} from "./principal-policy.js";
import {CompletionGate,executionProgress} from "./completion-gate.js";
import {registerNativeTools,submitNative,cancelNative,callerExecutionMetadata,executionOptions,preferredRoute,nativeRequestSchema,executionPlan} from "./native-tools.js";
import { authenticatedSubject } from "../../src/auth.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as z from "zod/v4";

import type { AgentCoreBackend, AgentCoreBroker, AgentCoreReadOperation } from "./agentcore-broker.js";
export type { AgentCoreReadOperation };
import type { ApprovalBroker } from "./approval-broker.js";
import { reconcileNativeContinuation } from "./approval-resume.js";
import {
  CapabilityPolicyEngine,
  evaluateUnifiedAuthority,
  type Capability,
  type CapabilityRequest,
} from "./capability-policy.js";
import {
  BackendHealthRegistry,
  type BackendId,
} from "./backend-health.js";
import { BackendCircuitBreaker } from "./circuit-breaker.js";
import { actionDigest } from "./capability-ticket.js";
import type { AppConfig } from "./config.js";
import { buildNonStopWaitHint } from "./execution-core.js";
import { EXECUTION_ADAPTERS, type ExecutionTaskKind } from "./execution-adapters.js";
import { ExecutionRouter } from "./execution-router.js";
import {
  FallbackPolicy,
  type ExecutionMode,
} from "./fallback-policy.js";
import { getPolicyProfile } from "./policy-profiles.js";
import { safeProjectTextReadAllowed } from "./safe-project-read.js";
import { RecoveryWorkflow } from "./recovery-workflow.js";
import { rdcRecoveryAdvice, rdcTaskStartRecoveryAdvice } from "./rdc-recovery.js";
import { runTool } from "../../src/tool-result.js";
import { compactExecutionReply, responseDetailSchema } from "./response-profile.js";
import { TOOL_ANNOTATIONS, toolAuthMetadata } from "../../src/tool-metadata.js";
import type { ExecutorRegistry } from "./executor-registry.js";
import {
  buildActionableRemediation,
  type UniversalExecutionLedger,
} from "./universal-execution-ledger.js";

const backendSchema = z.enum([
  "agentcore.antigravity",
  "agentcore.native",
  "remote_desktop",
  "tv_bridge",
  "coka_local",
]);

const taskSchema = z.enum([
  "project.read",
  "project.write",
  "project.test",
  "project.exec",
  "project.build",
  "project.deploy",
  "coka.release",
  "agentcore.canary",
  "agentcore.repair",
  "tradingview.compile",
  "tradingview.backtest",
  "tradingview.gui",
  "coka.sandbox",
]);

const modeSchema = z.enum(["auto", "cpaa", "rdc", "tvbridge", "local"]);

const capabilitySchema = z.enum([
  "workspace.read",
  "workspace.write",
  "workspace.exec",
  "host.read",
  "host.write",
  "host.exec",
  "tradingview.app",
  "tradingview.cdp",
  "loopback.http",
  "package.install",
  "destructive.fs",
  "real_trading",
  "secrets.read",
  "docker.socket",
  "browser.personal_profile",
  "host.unrestricted",
]);

const subjectId = authenticatedSubject;

function approvalUrl(config: AppConfig, requestId: string, serverInstanceId: string): string {
  const base = config.publicUrl
    ? `${config.publicUrl}/approvals/${encodeURIComponent(requestId)}`
    : `/approvals/${encodeURIComponent(requestId)}`;
  return `${base}?serverInstanceId=${encodeURIComponent(serverInstanceId)}`;
}

function nextActionForBackend(backend: BackendId): string {
  if (backend === "coka_local") {
    return "EXECUTE_COKA_LOCAL";
  }
  if (backend === "remote_desktop") {
    return "INVOKE_REMOTE_DESKTOP";
  }
  if (backend === "tv_bridge") {
    return "INVOKE_TV_BRIDGE";
  }
  return "INVOKE_AGENTCORE";
}

export interface ExecutionToolServices {
  health: BackendHealthRegistry;
  circuits: BackendCircuitBreaker;
  fallback: FallbackPolicy;
  recovery: RecoveryWorkflow;
  agentcoreBroker: AgentCoreBroker;
  executorRegistry?: ExecutorRegistry;
  universalLedger?: UniversalExecutionLedger;
}

/** Structural config slice: connector-next AppConfig does not carry
 * agentcoreStateFile yet (legacy env MCP_AGENTCORE_STATE_FILE). Once
 * config.ts adds it, the full AppConfig satisfies this type as-is. */
export interface ExecutionToolsConfig extends AppConfig {
  agentcoreStateFile?: string | undefined;
}

export function registerExecutionTools(
  server: McpServer,
  config: ExecutionToolsConfig,
  broker: ApprovalBroker,
  services: ExecutionToolServices,
): void {
  const authMetadata = toolAuthMetadata(config);
  registerNativeTools(server,config,services.agentcoreBroker,broker,services.executorRegistry);
  const completionGate=config.agentcoreStateFile?new CompletionGate(config.agentcoreStateFile+".completion"):undefined;

  // One bounded server-side wait replaces repeated client execution_status polling.
  // Subject-scoped reads only; never replay execution or change approval state.
  server.registerTool(
    "execution_wait",
    {
      title: "Wait for one execution result",
      description: "Wait ≤45s for owned execution. If waitComplete=false, call execution_wait again in the SAME turn until terminal; never report incomplete or replay uncertain writes.",
      inputSchema: {
        requestId: z.string().uuid().describe("AgentCore execution receipt ID."),
        waitMs: z.number().int().min(0).max(45000).default(45000).describe("Server wait milliseconds, ≤45000."),
        responseDetail: responseDetailSchema,
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, waitMs, responseDetail }, extra) =>
      runTool(async () => {
        const owner = subjectId(extra);
        const job = await services.agentcoreBroker.waitForSubjectResult(requestId, owner, waitMs);
        const stillPending = job.status === "queued" || job.status === "leased";
        return compactExecutionReply({
          request: job,
          ...executionProgress(job),
          ...services.agentcoreBroker.leaseDiagnostics(job),
          waitComplete: !stillPending,
          ...buildNonStopWaitHint(requestId, stillPending, 45000),
          forbidIncompleteUserReply: stillPending,
          nextPollAfterMs: 0,
        }, responseDetail);
      }),
  );

  const statusCooldown = new Map<string, number>();
  server.registerTool(
    "execution_status",
    {
      title: "Read execution backend status",
      description:
        "Read verified backend/job/task status; cannot change health.",
      inputSchema: {
        requestId: z.string().uuid().optional().describe("AgentCore execution receipt ID."),
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal task ID."),
        responseDetail: responseDetailSchema,
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, taskId, responseDetail }, extra) =>
      runTool(async () => {
        if (taskId && !requestId && services.universalLedger) {
          let taskRecord = services.universalLedger.getByTaskId(subjectId(extra), taskId);
          if (!taskRecord) {
            throw new Error("Unknown universal task");
          }
          const approvalId = taskRecord.approvalBinding?.approvalRequestId;
          if (approvalId) taskRecord = reconcileNativeContinuation(broker, services.agentcoreBroker,
            services.universalLedger, subjectId(extra), approvalId, taskId) ?? taskRecord;
          const linkedJob = taskRecord.transportRequestId
            ? services.agentcoreBroker.getForSubject(taskRecord.transportRequestId, subjectId(extra))
            : undefined;
          return compactExecutionReply({
            universalTask: taskRecord,
            ...(linkedJob ? { request: linkedJob, ...executionProgress(linkedJob) } : {}),
          }, responseDetail);
        }
        if (requestId) {
          const job = services.agentcoreBroker.getForSubject(requestId, subjectId(extra));
          if (!job) {
            const evidence=broker.releaseEvidenceForTransport(subjectId(extra),requestId);
            if(evidence) return {requestId,status:evidence.status,receiptSource:"retained_release_evidence",
              releaseExecutionEvidence:evidence,authority:"none",automaticReplay:false,
              canReportCompletion:false,reasonCode:"LIVE_EXECUTION_RECEIPT_UNAVAILABLE"};
            throw new Error("Unknown execution request");
          }
          const key = JSON.stringify([subjectId(extra), requestId]);
          const now = Date.now();
          const pending = job.status === "queued" || job.status === "leased";
          const next = statusCooldown.get(key) ?? 0;
          if (pending && now < next) {
            return { requestId, status: job.status, pollSuppressed: true,
              nextPollAfterMs: next - now, nextAction: "USE_EXECUTION_WAIT",
              canReportCompletion: false };
          }
          if (pending) {
            if (statusCooldown.size > 4096) statusCooldown.clear();
            statusCooldown.set(key, now + 5000);
          } else statusCooldown.delete(key);
          const linkedTask = services.universalLedger?.findByRequestId(subjectId(extra), requestId);
          return compactExecutionReply({
            request: job,
            ...executionProgress(job),
            ...services.agentcoreBroker.leaseDiagnostics(job),
            ...(linkedTask ? { universalTask: linkedTask } : {}),
            nextPollAfterMs: pending ? 5000 : 0,
          }, responseDetail);
        }
        const caller=callerExecutionMetadata(subjectId(extra),{}, {
          rdcMonthlyQuotaBlocked:services.health.get("remote_desktop").status==="RATE_LIMITED" && Boolean(services.health.get("remote_desktop").manualActionRequired)
        });
        return {
          backends: services.health.list().map((record) => ({
            ...record,
            circuit: services.circuits.snapshot(record.backend),
            adapter: EXECUTION_ADAPTERS[record.backend],
          })),
          executionControl: {
            preferred:caller.preferredRoute,combination:caller.options.combination,executionPlan:caller.executionPlan,principalAccess:caller.principalAccess,planProfile:"execution-plan-v1",
            directEnabled:caller.options.features.native,
            registeredProjects:services.agentcoreBroker.activeDevices().filter(d=>d.nativeDirect).flatMap(d=>d.projects.map(p=>({deviceId:d.deviceId,projectId:p.projectId,root:p.root,kind:p.kind??'git'}))),
            nativeDeviceProjects:services.agentcoreBroker.activeDevices().filter(d=>d.nativeDirect).flatMap(d=>d.projects.map(p=>p.projectId)),
            directRequest:{tool:"execution_request",profileId:"native-direct-v1",instruction:caller.principalAccess&&!caller.principalAccess.execEnabled?"JSON op=read/stat/write/batch; host exec is disabled; match task and capability to operation":"JSON op=read/stat/write/exec/batch; match task and capability to operation"},
          optionsProfile:"execution-options-v1",cancelProfile:"native-cancel-v1",completionProfile:"completion-task-v1",goalProfile:"goal-v1",completionEnforced:true,completionProtocol:{begin:"instruction JSON: action=begin, taskId, goal, required:[{id,description,verifier:{executable,args}}]",verify:"action=verify, taskId, checkId, requestId; successful exact verifier execution after begin required",finish:"action=finish, taskId; incomplete checks deny completion",status:"action=status, taskId",pause:"action=pause, taskId; pauses tracking, not a running job",resume:"action=resume, taskId; does not dispatch work",cancel:"action=cancel, taskId; terminal for the goal, not a running job"},automaticReplay:false,
          },
          rdcRecovery: rdcRecoveryAdvice(services.health.get("remote_desktop"), "status"),
          agentcoreTransport: {
            enabled: services.agentcoreBroker.enabled(),
            activeDevices: services.agentcoreBroker.activeDevices().length,
            devices: services.agentcoreBroker.activeDevices().map(device=>({
              deviceId:device.deviceId,platform:device.platform,version:device.version,
              releaseId:device.releaseId??null,manifestDigest:device.manifestDigest??null,
              protocolVersion:device.protocolVersion??null,workerStartedAt:device.workerStartedAt??null,
              workerReportedReleaseVerified:device.releaseVerified===true,
              otpPinMode:device.otpPinMode??null,livePinDigestsAdvertised:device.otpExecutableDigests!==undefined,
            })),
          },
        };
      }),
  );

  server.registerTool(
    "execution_route",
    {
      title: "Plan a policy-safe execution route",
      description:
        "Route by caller policy and verified health; no approvals, execution or self-reported health.",
      inputSchema: {
        profileId: z.string().default("coka-base").describe("Policy profile before routing."),
        projectId: z.string().min(1).max(128).describe("Project ID bound to decision."),
        providerLabel: z.string().min(1).max(64).optional().describe("Display only; auth uses client ID."),
        capability: capabilitySchema.describe("Capability for routing."),
        path: z.string().optional().describe("Exact requested path."),
        commandExecutable: z.string().regex(/^[A-Za-z0-9._+-]+$/).optional().describe("Bare executable for exact command."),
        commandArgs: z.array(z.string().max(2000)).max(64).optional().describe("Exact argv for commandExecutable."),
        networkTarget: z.string().optional().describe("Exact host:port."),
        task: taskSchema.describe("Task kind for routing."),
        mode: modeSchema.default("auto").describe("Route: auto/cpaa/rdc/tvbridge/local."),
        executorId: z.string().min(1).max(64).optional().describe("Registered executor ID."),
        workType: z.string().min(1).max(64).optional().describe("Optional universal work category."),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async (
      {
        profileId,
        projectId,
        providerLabel,
        capability,
        path,
        commandExecutable,
        commandArgs,
        networkTarget,
        task,
        mode,
        executorId,
        workType,
      },
      extra,
    ) =>
      runTool(async () => {
        if (commandArgs?.length && !commandExecutable) {
          throw new Error("commandArgs requires commandExecutable");
        }

        const request: CapabilityRequest = {
          capability: capability as Capability,
          subjectId: subjectId(extra),
          providerLabel,
          projectId,
          profileId,
          path,
          command: commandExecutable
            ? { executable: commandExecutable, args: commandArgs ?? [] }
            : undefined,
          networkTarget,
          task,
        };
        const advice=principalCapabilityAdvice(request.subjectId,request.capability,request.path);
        if(advice)return advice;
        const profile = getPolicyProfile(profileId);
        const policy = new CapabilityPolicyEngine(profile, broker.activeGrants()).evaluatePreview(request);
        const router = new ExecutionRouter(
          services.health,
          services.circuits,
          services.fallback,
        );
        const preferredBackend =
          providerLabel === "antigravity" || providerLabel === "agy"
            ? "agentcore.antigravity" as const
            : providerLabel === "native"
              ? "agentcore.native" as const
              : mode === "cpaa" && ["project.read", "project.write", "project.test", "project.exec"].includes(task)
                ? "agentcore.antigravity" as const
                : undefined;
        const route = router.route({
          task: task as ExecutionTaskKind,
          mode: mode as ExecutionMode,
          policyDecision: policy.decision,
          preferredBackend,
          backendEligible: (backend) => {
            if (services.executorRegistry && (services.executorRegistry.hasAnyExecutors() || executorId)) {
              const elig = services.executorRegistry.evaluateEligibility(
                { executorId, backend, projectId, path, capability: capability as Capability, task, workType },
                services.agentcoreBroker.activeDevices(),
                services.health,
                services.circuits,
              );
              if (elig.decision !== "ELIGIBLE" && elig.decision !== "UNSEEDED_LEGACY_COMPAT") {
                return false;
              }
            }
            return (
              !backend.startsWith("agentcore.") ||
              !services.agentcoreBroker.enabled() ||
              services.agentcoreBroker.canRoute(backend as AgentCoreBackend, projectId, path)
            );
          },
        });
        let executorEligibility: Record<string, unknown> | undefined;
        let remediation: Record<string, unknown> | undefined;
        if (services.executorRegistry && (services.executorRegistry.hasAnyExecutors() || executorId || workType)) {
          const elig = services.executorRegistry.evaluateEligibility(
            {
              executorId,
              backend: route.backend ?? preferredBackend,
              projectId,
              path,
              capability: capability as Capability,
              task,
              workType,
            },
            services.agentcoreBroker.activeDevices(),
            services.health,
            services.circuits,
          );
          executorEligibility = elig as unknown as Record<string, unknown>;
          if (elig.decision !== "ELIGIBLE" && elig.decision !== "UNSEEDED_LEGACY_COMPAT") {
            remediation = buildActionableRemediation({
              taskId: `route-${projectId}`,
              projectId,
              projectRoot: path,
              executorId: elig.executor?.executorId ?? executorId,
              workType,
              capability,
              errorCode: elig.decision === "CAPABILITY_OR_WORKTYPE_UNREGISTERED" ? "CAPABILITY_EXTENSION_REQUIRED" : elig.decision,
              errorMessage: elig.reason,
            }) as unknown as Record<string, unknown>;
          }
        }
        return {
          profileId,
          policy: {
            decision: policy.decision,
            reason: policy.reason,
            grantId: policy.grantId,
            remainingUses: policy.remainingUses,
          },
          route,
          ...(executorEligibility ? { executorEligibility } : {}),
          ...(remediation ? { remediation } : {}),
          preferredExecution: preferredRoute(),
          rdcFallbackEnabled: executionOptions().features.rdcFallback,
          rdcRecovery: rdcRecoveryAdvice(services.health.get("remote_desktop"), "status"),
        };
      }),
  );

  server.registerTool(
    "execution_request",
    {
      title: "Request or hand off bounded execution",
      description: "Native/AGY execution. goal-v1 = completion-task-v1: track requested goal, one task ID, exact verifier receipts; follow nextStep, advance or verify+finish, report only when canReportCompletion=true. Tracking does not dispatch/grant/resume chat. Recover authorized failures; pause only for required input/approval/cancel or verified blocker. Reuse scope approval; reconcile uncertain writes. native-direct-v1=operation JSON; native-cancel-v1=owned cancellation; execution-options-v1=switches. Roots/approvals enforced.",
      inputSchema: {
        profileId: z.string().default("coka-base").describe("Execution policy profile."),
        projectId: z.string().min(1).max(128).describe("Project ID bound to decision."),
        providerLabel: z.string().min(1).max(64).optional().describe("Optional human-readable provider label."),
        capability: capabilitySchema.describe("Exact action capability."),
        path: z.string().optional().describe("Exact action path."),
        commandExecutable: z.string().regex(/^[A-Za-z0-9._+-]+$/).optional().describe("Bare executable for approval."),
        commandArgs: z.array(z.string().max(2000)).max(64).optional().describe("Exact argv bound to the approval."),
        networkTarget: z.string().optional().describe("Exact host:port target, when applicable."),
        task: taskSchema.describe("Logical execution task."),
        mode: modeSchema.default("auto").describe("Route: auto/cpaa/rdc/tvbridge/local."),
        reason: z.string().max(1000).optional().describe("Short reason shown to the human approver."),
        planId: z.string().min(1).max(255).optional().describe("Canonical plan basename."),
        planSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("SHA-256 of the canonical plan."),
        timeoutSec: z.number().int().min(1).max(3600).optional().describe("AGY estimate; separate hard cap; Native timeout in JSON."),
        instruction: z.string().min(1).max(20_000).optional().describe("AgentCore instruction after policy approval."),
        workflowAction: z.enum(["create", "discuss", "finalize", "approve", "run", "resume", "verify"]).optional().describe("Optional AGY CA workflow stage."),
        workflowId: z.string().regex(/^wf-[A-Za-z0-9_-]{1,90}$/).optional().describe("CPAA workflow ID; retain across recovery."),
        approvalSignal: z.literal("1").optional().describe("Human Plan approval; never synthesize."),
        priority: z.enum(["urgent", "normal"]).optional().describe("Urgent first; FIFO per priority; default normal."),
        testIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Approved AgentCore test IDs."),
        buildIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Approved AgentCore build IDs."),
        deployIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Approved AgentCore deploy IDs."),
        pipelineOnly: z.boolean().optional().describe("Registered test/build/deploy; no AGY edits."),
        executionProfileId: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional().describe("AGY execution profile; no login switch."),
        writeTargets: z.array(z.string().min(1).max(1000)).max(1000).optional().describe("Approved manifest write targets."),
        readOperation: z
          .enum(["stat", "sha256", "text", "git_status"])
          .optional()
          .describe("Read-only op; task=project.read only."),
        maxBytes: z
          .number()
          .int()
          .min(1)
          .max(65_536)
          .optional()
          .describe("Text read byte cap."),
        collaboration: z
          .object({
            enabled: z.boolean().describe("Enable CPAA collaboration loop"),
            maxRepairRounds: z.number().int().min(0).max(3).default(3).optional().describe("Max repair rounds (0..3)"),
            budgetSec: z.number().int().min(1).max(3600).default(900).optional().describe("Execution budget seconds"),
          })
          .strict()
          .optional()
          .describe("Optional CPAA collaboration configuration"),
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal lifecycle task ID."),
        idempotencyKey: z.string().min(1).max(128).optional().describe("Idempotency key; prevents replay."),
        executorId: z.string().min(1).max(64).optional().describe("Optional registered executor ID."),
        workType: z.string().min(1).max(64).optional().describe("Optional universal work category."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveNonIdempotentOpen,
      _meta: authMetadata,
    },
    async (
      {
        profileId,
        projectId,
        providerLabel,
        capability,
        path,
        commandExecutable,
        commandArgs,
        networkTarget,
        task,
        mode,
        reason,
        planId,
        planSha256,
        instruction,
        timeoutSec,
        testIds,
        buildIds,
        deployIds,
        pipelineOnly,
        executionProfileId,
        writeTargets,
        workflowAction,
        workflowId,
        approvalSignal,
        readOperation,
        maxBytes,
        collaboration,
        priority,
        taskId,
        idempotencyKey,
        executorId,
        workType,
      },
      extra,
    ) =>
      runTool(async () => {
        const callerSubject = subjectId(extra);
        if (services.universalLedger && idempotencyKey) {
          const dup = services.universalLedger.checkDuplicate(callerSubject, projectId, idempotencyKey);
          if (dup.duplicate && dup.record) {
            return {
              decision: "DUPLICATE_PREVENTED",
              deduplicated: true,
              automaticReplay: false,
              taskId: dup.record.taskId,
              transportRequestId: dup.record.transportRequestId,
              stage: dup.record.stage,
              stageLabel: dup.record.stageLabel,
              existingReceipt: dup.record.executionReceipt,
              canReportCompletion: dup.record.canReportCompletion,
            };
          }
        }
        const trackedTaskId = taskId ?? (idempotencyKey ? `task-${idempotencyKey}` : undefined);
        if (services.universalLedger && trackedTaskId) {
          const priorTask = services.universalLedger.getByTaskId(callerSubject, trackedTaskId, projectId);
          if (priorTask && priorTask.stage === "COMPLETED" && priorTask.canReportCompletion) {
            return {
              decision: "DEDUPLICATED_COMPLETED_TASK",
              deduplicated: true,
              automaticReplay: false,
              taskId: priorTask.taskId,
              transportRequestId: priorTask.transportRequestId,
              stage: priorTask.stage,
              stageLabel: priorTask.stageLabel,
              existingReceipt: priorTask.executionReceipt,
              verificationReceipt: priorTask.verificationReceipt,
              canReportCompletion: true,
            };
          }
          services.universalLedger.upsertTask({
            taskId: trackedTaskId,
            subjectId: callerSubject,
            projectId,
            workType,
            executorId,
            mode,
            planId,
            planSha256,
            workflowId,
            idempotencyKey,
            stage: "PREFLIGHT",
          });
        }
        if (profileId === "completion-task-v1" || profileId === "goal-v1") {
          if(!completionGate)throw new Error("durable completion storage unavailable");
          if(!instruction)throw new Error("completion-task-v1 requires JSON instruction");
          if(task!=="project.read"||capability!=="host.read")throw new Error("completion metadata requires project.read/host.read");
          if(!services.agentcoreBroker.activeDevices().some(d=>d.projects.some(p=>p.projectId===projectId || p.kind==="directory")))throw new Error("unknown registered project");
          return completionGate.handle(subjectId(extra),projectId,JSON.parse(instruction),services.agentcoreBroker);
        }
        if (profileId === "execution-plan-v1") {return callerExecutionMetadata(subjectId(extra),instruction?JSON.parse(instruction):{},{
          rdcMonthlyQuotaBlocked:services.health.get("remote_desktop").status==="RATE_LIMITED" &&
            Boolean(services.health.get("remote_desktop").manualActionRequired)
        }).executionPlan;}
        if (profileId === "execution-options-v1") {return callerExecutionMetadata(subjectId(extra));}
        if (executionProfileId === "native-cancel-v1" || profileId === "native-cancel-v1") { if(task!=="project.exec"||capability!=="host.exec")throw new Error("native cancellation capability mismatch");if(!instruction)throw new Error("request ID required");return cancelNative(services.agentcoreBroker,JSON.parse(instruction).requestId,extra); }
        if (executionProfileId === "native-direct-v1" || profileId === "native-direct-v1") {
          if (!instruction) throw new Error("native-direct-v1 requires a JSON instruction");
          const native=nativeRequestSchema.parse(JSON.parse(instruction));
          const expected =
            native.op === "exec"
              ? ["project.exec", "host.exec"]
              : native.op === "write" ||
                  native.op === "patch" ||
                  native.op === "trash" ||
                  native.op === "clean_cache" ||
                  native.op === "mkdir" ||
                  native.op === "copy" ||
                  native.op === "move" ||
                  native.op === "pipeline"
                ? ["project.write", "host.write"]
                : ["project.read", "host.read"];
          if(task!==expected[0]||capability!==expected[1])throw new Error("native operation capability mismatch");
          if (services.universalLedger && trackedTaskId) {
            services.universalLedger.upsertTask({
              taskId: trackedTaskId,
              subjectId: callerSubject,
              projectId,
              workType,
              executorId,
              mode,
              idempotencyKey,
              stage: "PREFLIGHT",
              savedRequest: { kind: "native", nativeRequest: native as unknown as Record<string, unknown> },
            });
          }
          const nativeResult = await submitNative(config,services.agentcoreBroker,projectId,native,extra,broker,priority,undefined,services.executorRegistry);
          if (services.universalLedger && trackedTaskId) {
            const nr = nativeResult as { decision?: string; approvalRequestId?: string; transportRequestId?: string; status?: string; result?: { summary?: string; output?: string; changedPaths?: string[]; facts?: string[]; evidencePaths?: string[]; testsPassed?: boolean; errorCode?: string; errorMessage?: string } };
            if (nr.decision === "APPROVAL_REQUIRED" && nr.approvalRequestId) {
              services.universalLedger.bindApproval(callerSubject, projectId, trackedTaskId, {
                approvalRequestId: nr.approvalRequestId,
                executorId,
                status: "pending",
                boundAt: Date.now(),
              });
            } else if (nr.transportRequestId) {
              services.universalLedger.recordExecutionReceipt(callerSubject, projectId, trackedTaskId, {
                transportRequestId: nr.transportRequestId,
                status: nr.status ?? "queued",
                summary: nr.result?.summary,
                output: nr.result?.output,
                changedPaths: nr.result?.changedPaths,
                facts: nr.result?.facts,
                evidencePaths: nr.result?.evidencePaths,
                testsPassed: nr.result?.testsPassed,
                errorCode: nr.result?.errorCode,
                errorMessage: nr.result?.errorMessage,
                uncertainExecution: false,
                recordedAt: Date.now(),
              });
            }
          }
          return {
             ...nativeResult,
             ...(trackedTaskId ? { taskId: trackedTaskId } : {}),
             rdcRecovery: rdcTaskStartRecoveryAdvice(services.health,config.agentcoreStateFile),
           };
        }
        // Legacy static protected subjects remain restricted to native-direct-v1; authenticated OAuth principals may use authorized CPAA/AGY workflows (RFM2612151500).
        const _principalCheck = principalPolicyForSubject(subjectId(extra));
        if (_principalCheck?.entry.revoked) throw new Error("Principal policy revoked");
        if (_principalCheck && PROTECTED_SUBJECTS.has(subjectId(extra))) throw new Error("Registered principal requires native-direct-v1 bounded file operations; legacy and AGY instructions are denied");
        if ((mode === "cpaa" || workflowAction) && !executionOptions().features.agy) throw new Error("AGY delegation disabled; use native-direct-v1 or enabled RDC fallback");
        if (commandArgs?.length && !commandExecutable) {
          throw new Error("commandArgs requires commandExecutable");
        }
        let otpProof: ReturnType<typeof broker.findVerifiedOtpProof>;
        if (workflowAction) {
          if (!workflowId) throw new Error("CA workflowId is required");
          // Reject incomplete workflow scope before issuing an unusable OTP request.
          if (!profileId || !planId || !planSha256 || !path || !path.trim()) {
            throw new Error("CA workflow requires profileId, planId, planSha256 and explicit project path before approval");
          }
          if (workflowAction === "create" && !testIds?.length) {
            throw new Error("CA workflow create requires registered testIds before approval");
          }
          const mutatingStage = ["approve", "run", "resume"].includes(workflowAction);
          if (mutatingStage && (task !== "project.write" || capability !== "host.write")) {
            throw new Error("CA approval/execution requires project.write and host.write");
          }
          if (!mutatingStage && (task !== "project.read" || capability !== "host.read")) {
            throw new Error("CA discussion/metadata requires project.read and host.read");
          }
          if (workflowAction === "approve") {
            otpProof = broker.findVerifiedOtpProof({
              subjectId: subjectId(extra),
              projectId,
              profileId,
              workflowId,
              planId,
              planSha256,
              task,
              command:commandExecutable ? {executable:commandExecutable,args:commandArgs ?? []} : undefined,
              networkTarget,
              capability: capability as Capability,
              path,
              writeTargets,
              workflowRootScope: true,
            });
            if (!otpProof && approvalSignal !== "1") {
              throw new Error("Exact human joint approval required");
            }
          }
        }
        if ((planId && !planSha256) || (!planId && planSha256)) {
          throw new Error("planId and planSha256 must be provided together");
        }
        if (
          ["project.write", "project.test", "project.exec", "agentcore.canary"].includes(task) &&
          (!planId || !planSha256 || !instruction)
        ) {
          throw new Error("Mutating AgentCore tasks require planId, planSha256, and instruction");
        }
        if (readOperation && task !== "project.read") {
          throw new Error("readOperation is valid only with task=project.read");
        }
        if (maxBytes && readOperation !== "text") {
          throw new Error("maxBytes is valid only with readOperation=text");
        }
        if (task === "project.read" && readOperation === "git_status" && !path) {
          throw new Error("git_status requires the approved project root path");
        }

        const request: CapabilityRequest = {
          capability: capability as Capability,
          subjectId: subjectId(extra),
          providerLabel,
          projectId,
          profileId,
          path,
          command: commandExecutable
            ? { executable: commandExecutable, args: commandArgs ?? [] }
            : undefined,
          networkTarget,
          reason,
          task,
          workflowId,
          workflowRootScope: workflowAction !== undefined,
          planId,
          planSha256,
          writeTargets,
        };

        const profile = getPolicyProfile(profileId);
        const policyEngine = new CapabilityPolicyEngine(
          profile,
          broker.activeGrants(),
        );
        const boundedReadAutoAllow =
          task === "project.read" &&
          capability === "host.read" &&
          readOperation !== undefined &&
          ["stat", "sha256", "git_status"].includes(readOperation);
        const approvedCanaryAutoAllow =
          task === "agentcore.canary" &&
          capability === "host.exec" &&
          Boolean(planId && planSha256 && instruction);
        const trustedTextReadAutoAllow =
          task === "project.read" && capability === "host.read" &&
          readOperation === "text" &&
          safeProjectTextReadAllowed(subjectId(extra), projectId, path, maxBytes, services.agentcoreBroker);
        let scopeAutoAllow = false;
        if (services.executorRegistry && (services.executorRegistry.hasAnyExecutors() || executorId) && !workflowAction) {
          const elig = services.executorRegistry.evaluateEligibility(
            {
              executorId,
              projectId,
              path,
              capability: capability as Capability,
              task,
              workType,
            },
            services.agentcoreBroker.activeDevices(),
            services.health,
            services.circuits,
          );
          if (elig.decision === "ELIGIBLE" && elig.matchedScope?.autoAllowWithinRegisteredScope) {
            scopeAutoAllow = true;
          }
        }
        const unifiedPolicy = evaluateUnifiedAuthority({
          request,
          profile,
          grants: broker.activeGrants(),
          allowlistedCommands: executionOptions().commands,
          autoAllowWithinRegisteredScope: scopeAutoAllow,
        });
        const previewPolicy = unifiedPolicy;
        const policy = previewPolicy.decision !== "DENY" &&
            (boundedReadAutoAllow || approvedCanaryAutoAllow || trustedTextReadAutoAllow)
          ? {
              decision: "ALLOW" as const,
              reason: "Fixed read-only AgentCore operation; project/path is independently constrained by the registered device.",
            }
          : previewPolicy;

        if (policy.decision === "DENY") {
          const remediation = buildActionableRemediation({
            taskId: trackedTaskId ?? `req-${projectId}`,
            projectId,
            projectRoot: path,
            executorId,
            workType,
            capability,
            errorCode: "POLICY_DENIED",
            errorMessage: policy.reason,
          });
          if (services.universalLedger && trackedTaskId) {
            services.universalLedger.markFailedWithRemediation(callerSubject, projectId, trackedTaskId, remediation, "FAILED_OR_ACTION_REQUIRED");
          }
          return {
            decision: "BLOCKED_POLICY",
            profileId,
            policy,
            actionDigest: actionDigest(request),
            remediation,
          };
        }

        if (policy.decision === "APPROVAL_REQUIRED") {
          if (workflowAction && broker.activeExactScope(request)) {
            return {
              decision: "ACTIVE_GRANT_SCOPE_MISMATCH",
              canReportCompletion: false,
              actionDigest: actionDigest(request),
              nextAction: "INSPECT_EXISTING_APPROVAL_BINDINGS",
            };
          }
          const pending = broker.requestApproval(request);
          const details = broker.getStatusDetails(pending.requestId)!;
          if (services.universalLedger && trackedTaskId) {
            services.universalLedger.bindApproval(callerSubject, projectId, trackedTaskId, {
              approvalRequestId: pending.requestId,
              scopeDigest: broker.pendingScopeDigest(pending.request),
              planId,
              planSha256,
              executorId,
              status: "pending",
              boundAt: Date.now(),
              expiresAt: pending.expiresAt,
            });
          }
          return {
            ...details,
            ...(trackedTaskId ? { taskId: trackedTaskId } : {}),
            decision: "APPROVAL_REQUIRED",
            profileId,
            policy,
            actionDigest: actionDigest(request),
            ...broker.approvalGuidance(approvalUrl(config, pending.requestId, broker.serverInstanceId), pending.request),
          };
        }

        const router = new ExecutionRouter(
          services.health,
          services.circuits,
          services.fallback,
        );
        const preferredBackend =
          providerLabel === "antigravity" || providerLabel === "agy"
            ? "agentcore.antigravity" as const
            : providerLabel === "native"
              ? "agentcore.native" as const
              : mode === "cpaa" && ["project.read", "project.write", "project.test", "project.exec"].includes(task)
                ? "agentcore.antigravity" as const
                : undefined;
        const route = router.route({
          task: task as ExecutionTaskKind,
          mode: mode as ExecutionMode,
          policyDecision: policy.decision,
          preferredBackend,
          backendEligible: (backend) =>
            !backend.startsWith("agentcore.") ||
            !services.agentcoreBroker.enabled() ||
            services.agentcoreBroker.canRoute(backend as AgentCoreBackend, projectId, path),
        });

        if(route.backend==="remote_desktop"&&!executionOptions().features.rdcFallback)return {decision:"DISABLED",reason:"RDC fallback disabled",nextAction:"STOP"};
        if(route.backend?.startsWith("agentcore.")&&["project.write","project.test","project.exec"].includes(task)&&!executionOptions().features.agy)return {decision:"DISABLED",reason:"AGY delegation disabled",nextAction:"USE_ENABLED_NATIVE_DIRECT"};
        if ((route.decision === "ROUTE" || route.decision === "PROBE") && route.backend) {
          const adapter = EXECUTION_ADAPTERS[route.backend];
          const externalHandoff = route.backend !== "coka_local";
          const agentcoreBackend =
            route.backend === "agentcore.native" || route.backend === "agentcore.antigravity"
              ? (route.backend as AgentCoreBackend)
              : undefined;

          if (
            agentcoreBackend &&
            services.agentcoreBroker.enabled() &&
            !services.agentcoreBroker.canRoute(agentcoreBackend, projectId, path)
          ) {
            return {
              decision: "TRANSPORT_UNAVAILABLE",
              profileId,
              policy,
              route,
              actionDigest: actionDigest(request),
              reason:
                "CONTROL_PLANE_TRANSPORT_MISSING: no active AgentCore device is registered for this project/path.",
              nextAction: "AWAIT_AGENTCORE_DEVICE",
              rdcRecovery: rdcTaskStartRecoveryAdvice(services.health,config.agentcoreStateFile),
            };
          }

          // For direct Plan mutations, check the actual executor's independent
          // Plan gate before spending the caller's grant. No caller-provided
          // approval flag or preflight result can satisfy this check.
          let planAdmissionDevice: string | undefined;
          if (agentcoreBackend === "agentcore.antigravity" && services.agentcoreBroker.enabled()
              && !workflowAction && task !== "project.read" && planId && planSha256) {
            const admission = services.agentcoreBroker.enqueue({
              subjectId: request.subjectId, backend: agentcoreBackend, projectId,
              task: "project.read", capability: "host.read", path,
              actionDigest: actionDigest(request), probeRequired: false,
              planId, planSha256, readOperation: "plan_approval_check", timeoutSec: 20, priority,
            });
            const checked = await services.agentcoreBroker.waitForSubjectResult(admission.requestId, request.subjectId, 15000);
            if (checked.status !== "completed" || checked.result?.testsPassed !== true
                || !checked.result.facts?.includes("plan_sha256=" + planSha256.toLowerCase())) {
              return {
                ...(trackedTaskId ? { taskId: trackedTaskId } : {}),
                decision: "PLAN_ADMISSION_UNVERIFIED", profileId, policy, route,
                preflightRequestId: checked.requestId, preflightStatus: checked.status,
                reason: checked.result?.errorMessage ?? "Independent executor Plan approval has not been verified",
                nextAction: "RECONCILE_PLAN_APPROVAL_BEFORE_DISPATCH",
                grantConsumed: false, dispatchPerformed: false, automaticReplay: false,
                canReportCompletion: false,
              };
            }
            planAdmissionDevice = checked.deviceId;
          }

          const handoffPolicy = externalHandoff && !boundedReadAutoAllow && !approvedCanaryAutoAllow && !trustedTextReadAutoAllow
            ? policyEngine.evaluate(request)
            : policy;
          broker.persist();
          if (handoffPolicy.decision !== "ALLOW") {
            throw new Error("Capability became unavailable before external handoff issuance");
          }

          const baseHandoff = {
            backend: route.backend,
            transport: adapter.transport,
            provider: adapter.provider,
            task,
            capability,
            path,
            command: request.command,
            networkTarget,
            actionDigest: actionDigest(request),
            probeRequired: route.decision === "PROBE",
            nextAction: nextActionForBackend(route.backend),
            grantConsumption: externalHandoff
              ? "at_handoff_issuance"
              : "not_consumed_by_ordinary_local_route",
            ...(route.backend==="coka_local"?{
              signedExecutionGuidance:"For an explicitly reviewed workspace.approved-exec-v1 or workspace.signed-exec-v1 request, use approval_resume and exec_command with signedApproval and exact saved argv. Ordinary sandbox execution does not consume this grant."
            }:{}),
          };

          if (agentcoreBackend && services.agentcoreBroker.enabled()) {
            if (workflowAction === "approve" && otpProof && !broker.consumeOtpProof(otpProof.proofId)) throw new Error("OTP approval expired before handoff");
            const job = services.agentcoreBroker.enqueue({
              subjectId: request.subjectId,
              providerLabel,
              backend: agentcoreBackend,
              projectId,
              task,
              capability,
              path,
              command: request.command
                ? { executable: request.command.executable, args: request.command.args ?? [] }
                : undefined,
              networkTarget,
              actionDigest: actionDigest(request),
              probeRequired: route.decision === "PROBE",
              planId,
              planSha256,
              instruction,
              timeoutSec: executionOptions().features.adaptiveTime ? executionOptions().timing.hardMaxSec : timeoutSec,
              estimatedTimeoutSec: timeoutSec,
              testIds,
              buildIds,
              deployIds,
              pipelineOnly,
              executionProfileId,
              writeTargets,
              workflowAction,
              workflowId,
              approvalSignal: (workflowAction === "approve" && otpProof) ? "1" : approvalSignal,
              readOperation,
              maxBytes,
              collaboration,
              priority,
            }, Date.now(), planAdmissionDevice);
            let latestJob = job;
            const opts = executionOptions();
            if (agentcoreBackend === "agentcore.native" && opts.features.shortWait && opts.timing.shortWaitMs > 0) {
              latestJob = await services.agentcoreBroker.waitForSubjectResult(job.requestId, request.subjectId, opts.timing.shortWaitMs);
            }
            if (services.universalLedger && trackedTaskId) {
              services.universalLedger.recordExecutionReceipt(callerSubject, projectId, trackedTaskId, {
                transportRequestId: latestJob.requestId,
                status: latestJob.status,
                summary: latestJob.result?.summary,
                output: latestJob.result?.output,
                changedPaths: latestJob.result?.changedPaths,
                facts: latestJob.result?.facts,
                evidencePaths: latestJob.result?.evidencePaths,
                testsPassed: latestJob.result?.testsPassed,
                errorCode: latestJob.result?.errorCode,
                errorMessage: latestJob.result?.errorMessage,
                uncertainExecution: services.agentcoreBroker.leaseDiagnostics(latestJob).uncertainExecution,
                recordedAt: Date.now(),
              });
            }
            const stillPending = latestJob.status === "queued" || latestJob.status === "leased";
            return {
              ...(trackedTaskId ? { taskId: trackedTaskId } : {}),
              decision: route.decision,
              profileId,
              policy: handoffPolicy,
              route,
              transportRequestId: latestJob.requestId,
              transportStatus: latestJob.status,
              result: latestJob.result,
              ...executionProgress(latestJob),
              waitRecommendedTool: stillPending ? "execution_wait" : undefined,
              rdcRecovery: rdcTaskStartRecoveryAdvice(services.health,config.agentcoreStateFile),
              handoff: {
                ...baseHandoff,
                deviceId: latestJob.deviceId,
                projectRoot: latestJob.projectRoot,
                nextAction: "AWAIT_AGENTCORE_RESULT",
              },
            };
          }

          return {
            decision: route.decision,
            profileId,
            policy: handoffPolicy,
            route,
            handoff: baseHandoff,
            rdcRecovery: rdcTaskStartRecoveryAdvice(services.health,config.agentcoreStateFile),
          };
        }

        return {
          decision: route.decision,
          profileId,
          policy,
          route,
          actionDigest: actionDigest(request),
          rdcRecovery: rdcTaskStartRecoveryAdvice(services.health,config.agentcoreStateFile),
        };
      }),
  );

  server.registerTool(
    "execution_recovery",
    {
      title: "Read backend recovery plan",
      description:
        "Read verified-health recovery plan; no repair or grant.",
      inputSchema: {
        backend: backendSchema.describe("Backend for verified health/recovery."),
        trigger: z.enum(["status", "task_start", "manual"]).default("status")
          .describe("Read-only advice; no probe/poll."),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ backend, trigger }) =>
      runTool(async () => {
        const record = services.health.get(backend as BackendId);
        return {
          health: record,
          circuit: services.circuits.snapshot(record.backend),
          recovery: services.recovery.plan(record),
          recoveryAdvice: backend === "remote_desktop"
            ? rdcRecoveryAdvice(record, trigger === "task_start" ? "status" : trigger)
            : undefined,
        };
      }),
  );
}
