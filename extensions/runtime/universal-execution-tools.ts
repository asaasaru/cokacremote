import {dirname} from "node:path";
import {reconcileRelease} from "./reconcile-release.js";
import { createHash, randomUUID } from "node:crypto";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as z from "zod/v4";

import type { AgentCoreBackend, AgentCoreBroker } from "./agentcore-broker.js";
import type { ApprovalBroker } from "./approval-broker.js";
import { reconcileNativeContinuation } from "./approval-resume.js";
import { authenticatedSubject } from "../../src/auth.js";
import type { BackendHealthRegistry } from "./backend-health.js";
import {
  CapabilityPolicyEngine,
  classifyAuthorityTier,
  type Capability,
  type CapabilityRequest,
} from "./capability-policy.js";
import { actionDigest } from "./capability-ticket.js";
import type { BackendCircuitBreaker } from "./circuit-breaker.js";
import { CompletionGate } from "./completion-gate.js";
import type { AppConfig } from "./config.js";
import {
  CANONICAL_WORK_CATEGORIES,
  ExecutorRegistry,
  HARD_EXCLUDED_AUTHORITY,
  executorBackendSchema,
  executorModeSchema,
  executorPlatformSchema,
  executorProjectScopeSchema,
  inspectNativeScopeAlignment,
} from "./executor-registry.js";
import { executionOptions, nativeRequestSchema, submitNativeForSubject } from "./native-tools.js";
import { getPolicyProfile } from "./policy-profiles.js";
import { ordinaryEnrollmentWebEligible } from "./ordinary-enrollment-review.js";
import { TOOL_ANNOTATIONS, toolAuthMetadata } from "../../src/tool-metadata.js";
import { runTool } from "../../src/tool-result.js";
import {
  UniversalExecutionLedger,
  buildActionableRemediation,
} from "./universal-execution-ledger.js";

const subjectId = authenticatedSubject;

const capabilityAnySchema = z.enum([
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

function approvalUrl(config: AppConfig, requestId: string, serverInstanceId: string): string {
  const base = config.publicUrl
    ? `${config.publicUrl}/approvals/${encodeURIComponent(requestId)}`
    : `/approvals/${encodeURIComponent(requestId)}`;
  return `${base}?serverInstanceId=${encodeURIComponent(serverInstanceId)}`;
}

function operatorExecutorsUrl(config: AppConfig): string {
  return config.publicUrl ? `${config.publicUrl}/approvals/executors` : "/approvals/executors";
}

function extractSha256FromJob(job: { result?: { facts?: string[]; output?: string } }): string | undefined {
  for (const fact of job.result?.facts ?? []) {
    const match = fact.match(/^sha256=([a-f0-9]{64})$/i);
    if (match?.[1]) return match[1].toLowerCase();
  }
  const out = job.result?.output;
  if (typeof out === "string" && out.trim().startsWith("{")) {
    try {
      const parsed = JSON.parse(out) as Record<string, unknown>;
      if (typeof parsed.sha256 === "string" && /^[a-f0-9]{64}$/i.test(parsed.sha256)) {
        return parsed.sha256.toLowerCase();
      }
      if (typeof parsed.after_sha256 === "string" && /^[a-f0-9]{64}$/i.test(parsed.after_sha256)) {
        return parsed.after_sha256.toLowerCase();
      }
      if (typeof parsed.content === "string") {
        return createHash("sha256").update(parsed.content, "utf8").digest("hex");
      }
    } catch {
      // ignore non-JSON output
    }
  }
  return undefined;
}

export interface UniversalToolServices {
  agentcoreBroker: AgentCoreBroker;
  approvalBroker: ApprovalBroker;
  health: BackendHealthRegistry;
  circuits: BackendCircuitBreaker;
  executorRegistry: ExecutorRegistry;
  universalLedger: UniversalExecutionLedger;
}

/** AppConfig plus the AgentCore state path. The field is optional here so
 * this module typechecks before config.ts grows MCP_AGENTCORE_STATE_FILE;
 * when present, the CompletionGate directory is derived exactly as in the
 * legacy server (state file path plus .completion suffix). When absent, the
 * completion-gate checks in execution_verify/execution_cancel are skipped,
 * matching legacy behavior with no state file configured. */
export type UniversalToolsConfig = AppConfig & {
  agentcoreStateFile?: string | undefined;
};

export function registerUniversalExecutionTools(
  server: McpServer,
  config: UniversalToolsConfig,
  services: UniversalToolServices,
): void {
  const authMetadata = toolAuthMetadata(config);
  const completionGate = config.agentcoreStateFile
    ? new CompletionGate(`${config.agentcoreStateFile}.completion`)
    : undefined;

  server.registerTool(
    "executor_register",
    {
      title: "Submit an operator-reviewed executor registration request",
      description:
        "Submit executor for independent review or read existing enrollment; no self-activation/grant.",
      inputSchema: {
        executorId: z.string().regex(/^[a-z0-9][a-z0-9_.-]{1,63}$/).describe("Executor ID (exec-mac-native)."),
        label: z.string().min(1).max(160).optional().describe("Human-readable executor label."),
        deviceId: z.string().min(1).max(128).describe("Device ID (vicMac.local/m/coka_local)."),
        platform: executorPlatformSchema.describe("Target OS/runtime platform."),
        backend: executorBackendSchema.describe("Control-plane backend."),
        mode: executorModeSchema.default("auto").describe("Preferred routing mode."),
        role: z.string().min(1).max(128).default("universal-host-executor").describe("Executor role."),
        purpose: z.string().min(1).max(128).default("UNIVERSAL_EXECUTION").describe("Operational purpose."),
        supportedWorkTypes: z.array(z.string().regex(/^[a-z0-9][a-z0-9_.-]{1,63}$/)).min(1).max(64).describe("Supported universal work types."),
        capabilities: z.array(capabilityAnySchema).min(1).max(16).describe("Scoped capabilities; hard denies rejected."),
        projectScopes: z.array(executorProjectScopeSchema).max(256).default([]).describe("Project/root scopes."),
        perReleaseHumanApprovalRequired: z.boolean().default(false).describe("Require per-release human approval."),
        rfm: z.string().regex(/^RFM[0-9]{10}$/).optional().describe("Optional linked RFM identifier."),
      },
      annotations: TOOL_ANNOTATIONS.additiveNonIdempotentClosed,
      _meta: authMetadata,
    },
    async (args, extra) =>
      runTool(() => {
        const result = services.executorRegistry.submitEnrollmentRequest(subjectId(extra), args);
        const enrollment = result.enrollmentRequest;
        const cdhReview = enrollment?.spec.executorId === "exec-mac-cdh-release";
        let ordinaryReview = false;
        if (enrollment) {
          try { ordinaryReview = ordinaryEnrollmentWebEligible(enrollment, services.executorRegistry, services.agentcoreBroker.activeDevices(), executionOptions().managedRoots); }
          catch { ordinaryReview = false; }
        }
        const webReview = cdhReview || ordinaryReview;
        const ordinaryIntent = enrollment?.spec.backend === "agentcore.native" &&
          enrollment.spec.role === "universal-host-executor" &&
          enrollment.spec.purpose !== "COKA_DEPLOYMENT" &&
          enrollment.spec.projectScopes.length > 0;
        return {
          ...result,
          registrationGrantsUnrestrictedExecution: false,
          approvalRoute: webReview ? "authenticated_request_web_review" : ordinaryIntent ? "scope_review_required" : enrollment ? "operator_admin_review" : "existing_registration",
          ...(webReview && enrollment ? {
            operatorWebUrl: approvalUrl(config, enrollment.requestId, services.approvalBroker.serverInstanceId),
          } : ordinaryIntent ? {
            reviewGuidance: "Check the existing worker and approved managed root, and preserve the request. Do not escalate an ordinary registration to an administrator key or create a duplicate request.",
          } : {
            operatorWebUrl: operatorExecutorsUrl(config),
          }),
          ...(!ordinaryIntent ? {operatorAdminUrl: enrollment ? `${operatorExecutorsUrl(config)}?requestId=${encodeURIComponent(enrollment.requestId)}` : operatorExecutorsUrl(config)} : {}),
          ...(webReview && enrollment ? {
            approvalReview: {
              title: "Coka 실행기 등록 검토",
              summary: cdhReview ? "실행기 등록만 검토합니다. 실제 배포에는 별도의 배치별 인간 승인이 필요합니다." : "인증된 운영자 브라우저에서 표시된 일반 등록만 승인합니다. 기존 실행 정책은 유지됩니다.",
              requestId: enrollment.requestId,
              scopeDigest: enrollment.requestSha256,
              collapsedByDefault: true,
              inlineDecisionAvailable: false,
              reviewOnly: true,
            },
          } : {}),
          excludedAuthority: [...HARD_EXCLUDED_AUTHORITY],
        };
      }),
  );

  server.registerTool(
    "executor_status",
    {
      title: "Inspect registered executors and live worker readiness",
      description:
        "Read executor enrollment/revocation/expiry, live connections and health.",
      inputSchema: {
        executorId: z.string().min(1).max(64).optional().describe("Optional specific executor ID."),
        platform: executorPlatformSchema.optional().describe("Optional platform filter."),
        includePendingRequests: z.boolean().default(false).describe("Include pending enrollments."),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ executorId, platform, includePendingRequests }) =>
      runTool(() => {
        const liveDevices = services.agentcoreBroker.activeDevices();
        const executors = (
          executorId
            ? [services.executorRegistry.getExecutor(executorId)].filter((x): x is NonNullable<typeof x> => Boolean(x))
            : services.executorRegistry.listExecutors()
        )
          .filter((e) => !platform || e.platform === platform)
          .map((exec) => {
            const live = liveDevices.find(
              (d) => d.deviceId === exec.deviceId && d.backends.includes(exec.backend as AgentCoreBackend),
            );
            const backendHealth = services.health.get(exec.backend);
            // RDC is not an AgentCore Worker. Backend-wide health alone also
            // cannot prove the connection state of this particular RDC device.
            const rdcDeviceUnverified = exec.backend === "remote_desktop";
            return {
              ...exec,
              liveConnected:
                rdcDeviceUnverified
                  ? null
                  : exec.backend === "coka_local"
                    ? backendHealth.status === "HEALTHY"
                    : Boolean(live),
              liveState:
                rdcDeviceUnverified
                  ? "UNKNOWN"
                  : exec.backend === "coka_local"
                    ? backendHealth.status
                    : live
                      ? "ONLINE"
                      : exec.platform === "windows"
                        ? "OFFLINE_ON_DEMAND_PENDING_DEVICE"
                        : "OFFLINE",
              connectionEvidenceSource: rdcDeviceUnverified
                ? "RDC_DEVICE_PROBE_REQUIRED"
                : exec.backend === "coka_local" ? "LOCAL_BACKEND_HEALTH" : "AGENTCORE_WORKER",
              liveWorker: live
                ? {
                    releaseId: live.releaseId ?? null,
                    manifestDigest: live.manifestDigest ?? null,
                    releaseVerified: live.releaseVerified === true,
                    otpPinMode: live.otpPinMode ?? null,
                    registeredProjectsCount: live.projects.length,
                  }
                : null,
              scopeAlignment: inspectNativeScopeAlignment(exec, liveDevices),
              backendHealth,
              circuit: services.circuits.snapshot(exec.backend),
            };
          });
        return {
          registrySeeded: services.executorRegistry.hasAnyExecutors(),
          executorCount: executors.length,
          executors,
          liveDeviceCount: liveDevices.length,
          ...(includePendingRequests
            ? { pendingEnrollmentRequests: services.executorRegistry.listEnrollmentRequests() }
            : {}),
        };
      }),
  );

  server.registerTool(
    "executor_capabilities",
    {
      title: "Query supported work types, capabilities, pins, and extension template",
      description:
        "Read work categories, eligible executors/scopes, allowed commands, pins and hard denies.",
      inputSchema: {
        executorId: z.string().min(1).max(64).optional().describe("Optional executor ID filter."),
        projectId: z.string().min(1).max(128).optional().describe("Optional project ID filter."),
        workType: z.string().min(1).max(64).optional().describe("Optional work type filter."),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ executorId, projectId, workType }) =>
      runTool(() => {
        const opts = executionOptions();
        const liveDevices = services.agentcoreBroker.activeDevices();
        const executors = services.executorRegistry
          .listExecutors()
          .filter((e) => !executorId || e.executorId === executorId)
          .filter((e) => !workType || e.supportedWorkTypes.includes(workType))
          .filter(
            (e) =>
              !projectId ||
              e.projectScopes.some((s) => s.projectId === "*" || s.projectId === projectId),
          );
        const customWorkTypes = [
          ...new Set(executors.flatMap((e) => e.supportedWorkTypes)),
        ].filter((w) => !(CANONICAL_WORK_CATEGORIES as readonly string[]).includes(w));
        return {
          canonicalWorkCategories: [...CANONICAL_WORK_CATEGORIES],
          customWorkCategories: customWorkTypes,
          matchingExecutors: executors.map((e) => ({
            executorId: e.executorId,
            deviceId: e.deviceId,
            platform: e.platform,
            backend: e.backend,
            effectiveStatus: e.effectiveStatus,
            supportedWorkTypes: e.supportedWorkTypes,
            capabilities: e.capabilities,
            projectScopes: projectId
              ? e.projectScopes.filter((s) => s.projectId === "*" || s.projectId === projectId)
              : e.projectScopes,
          })),
          allowlistedCommands: opts.commands,
          pinnedExecutablesByDevice: liveDevices.map((d) => ({
            deviceId: d.deviceId,
            platform: d.platform,
            otpPinMode: d.otpPinMode ?? null,
            otpExecutables: d.otpExecutables ?? [],
          })),
          hardDeniedCapabilities: [...HARD_EXCLUDED_AUTHORITY],
          extensionTemplate: {
            addCapabilityCommand:
              "python3 -B scripts/coka_executor_admin.py add-capability --executor-id <executorId> --work-types <workType> --capabilities <cap>",
            addProjectCommand:
              "python3 -B scripts/coka_executor_admin.py add-project --executor-id <executorId> --project-id <projectId> --root <absRoot> --kind git",
          },
        };
      }),
  );

  server.registerTool(
    "execution_approve",
    {
      title: "Link an existing human approval or create a Plan-scoped approval request",
      description:
        "Bind genuine human grant to taskId; reuse matching Plan grant or request one Plan-batched approval; never fabricate.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).describe("Universal task ID."),
        projectId: z.string().min(1).max(128).describe("Stable project ID."),
        approvalRequestId: z.string().uuid().optional().describe("Approval ID to verify/bind."),
        grantId: z.string().uuid().optional().describe("Active grant ID to verify/bind."),
        planId: z.string().min(1).max(255).optional().describe("Canonical plan basename."),
        planSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("Canonical plan SHA-256."),
        workflowId: z.string().regex(/^wf-[A-Za-z0-9_-]{1,90}$/).optional().describe("Optional CPAA workflow ID."),
        executorId: z.string().min(1).max(64).optional().describe("Target executor ID."),
        approvalChannel: z.enum(["external-otp", "chat-plan-signal"]).optional().describe("Tier 2 genuine chat-plan-signal '1'; Tier 3 external OTP."),
        approvalSignal: z.literal("1").optional().describe("Genuine human Plan '1' for Tier 2."),
        requestBatchScope: z
          .object({
            capability: capabilityAnySchema,
            capabilities: z.array(capabilityAnySchema).min(1).max(16).optional(),
            path: z.string().min(1).max(2048),
            paths: z.array(z.string().min(1).max(2048)).min(1).max(1000).optional(),
            commandSpecs: z
              .array(
                z.object({
                  executable: z.string().regex(/^[A-Za-z0-9._+-]+$/),
                  args: z.array(z.string().max(2000)).max(64),
                }),
              )
              .max(64)
              .optional(),
            tasks: z.array(z.enum(["project.read", "project.write", "project.test", "project.exec"])).max(4).optional(),
            title: z.string().min(1).max(120).optional(),
            reason: z.string().max(1000).optional(),
          })
          .optional()
          .describe("No active grant: request one Plan scope."),
      },
      annotations: TOOL_ANNOTATIONS.additiveNonIdempotentClosed,
      _meta: authMetadata,
    },
    async (args, extra) =>
      runTool(() => {
        const owner = subjectId(extra);
        const now = Date.now();
        let existingTask = services.universalLedger.getByTaskId(owner, args.taskId, args.projectId);
        if (existingTask && existingTask.stage === "COMPLETED" && existingTask.canReportCompletion) {
          return {
            decision: "DEDUPLICATED_COMPLETED_TASK",
            deduplicated: true,
            automaticReplay: false,
            taskId: existingTask.taskId,
            stage: existingTask.stage,
            stageLabel: existingTask.stageLabel,
            executionReceipt: existingTask.executionReceipt ?? null,
            verificationReceipt: existingTask.verificationReceipt ?? null,
            canReportCompletion: true,
          };
        }
        if (!existingTask) {
          existingTask = services.universalLedger.upsertTask({
            taskId: args.taskId,
            subjectId: owner,
            projectId: args.projectId,
            executorId: args.executorId,
            planId: args.planId,
            planSha256: args.planSha256,
            workflowId: args.workflowId,
            stage: "PREFLIGHT",
          });
        }

        if (args.approvalRequestId) {
          const pending = services.approvalBroker.getPending(args.approvalRequestId);
          if (!pending || pending.request.subjectId !== owner) {
            throw new Error("Unknown approval request");
          }
          if (pending.request.projectId !== args.projectId) {
            throw new Error("Approval request project mismatch");
          }
          const details = services.approvalBroker.getStatusDetails(args.approvalRequestId)!;
          if (details.status === "approved" && details.grantStatus === "active") {
            const grant = pending.grantId ? services.approvalBroker.getGrant(pending.grantId) : undefined;
            const updated = services.universalLedger.bindApproval(
              owner,
              args.projectId,
              args.taskId,
              {
                approvalRequestId: pending.requestId,
                grantId: pending.grantId,
                scopeDigest: services.approvalBroker.pendingScopeDigest(pending.request),
                planId: args.planId ?? pending.request.planId,
                planSha256: args.planSha256 ?? pending.request.planSha256,
                executorId: args.executorId ?? existingTask.executorId,
                status: "approved",
                boundAt: now,
                expiresAt: grant?.expiresAt ?? pending.expiresAt,
              },
              now,
            );
            return {
              decision: "APPROVAL_LINKED",
              taskId: updated.taskId,
              stage: updated.stage,
              stageLabel: updated.stageLabel,
              approvalBinding: updated.approvalBinding,
              nextAction: "CALL_EXECUTION_RESUME",
            };
          }
          if (details.status === "pending") {
            const updated = services.universalLedger.bindApproval(
              owner,
              args.projectId,
              args.taskId,
              {
                approvalRequestId: pending.requestId,
                scopeDigest: services.approvalBroker.pendingScopeDigest(pending.request),
                planId: args.planId ?? pending.request.planId,
                planSha256: args.planSha256 ?? pending.request.planSha256,
                executorId: args.executorId ?? existingTask.executorId,
                status: "pending",
                boundAt: now,
                expiresAt: pending.expiresAt,
              },
              now,
            );
            return {
              decision: "APPROVAL_REQUIRED",
              taskId: updated.taskId,
              stage: updated.stage,
              stageLabel: updated.stageLabel,
              approvalRequestId: pending.requestId,
              scopeDigest: updated.approvalBinding?.scopeDigest,
              ...services.approvalBroker.approvalGuidance(
                approvalUrl(config, pending.requestId, services.approvalBroker.serverInstanceId),
                pending.request,
              ),
            };
          }
          const terminalStatus =
            details.status === "denied"
              ? "denied"
              : details.grantStatus === "revoked"
                ? "revoked"
                : "expired";
          const remediation = buildActionableRemediation({
            taskId: args.taskId,
            projectId: args.projectId,
            projectRoot: pending.request.path,
            executorId: args.executorId ?? existingTask.executorId,
            errorCode: `APPROVAL_${terminalStatus.toUpperCase()}`,
            errorMessage: `Approval ${pending.requestId} is ${terminalStatus} (grantStatus=${details.grantStatus ?? "none"}).`,
          });
          services.universalLedger.bindApproval(
            owner,
            args.projectId,
            args.taskId,
            {
              approvalRequestId: pending.requestId,
              grantId: pending.grantId,
              status: terminalStatus,
              boundAt: now,
            },
            now,
          );
          const failed = services.universalLedger.markFailedWithRemediation(
            owner,
            args.projectId,
            args.taskId,
            remediation,
            "FAILED_OR_ACTION_REQUIRED",
            now,
          );
          return {
            decision: `APPROVAL_${terminalStatus.toUpperCase()}`,
            taskId: failed.taskId,
            stage: failed.stage,
            stageLabel: failed.stageLabel,
            remediation,
          };
        }

        if (args.grantId) {
          const grant = services.approvalBroker.getGrant(args.grantId);
          if (!grant || grant.subjectId !== owner || grant.projectId !== args.projectId) {
            throw new Error("Unknown or unauthorized capability grant");
          }
          const expiredOrRevoked =
            grant.revokedAt !== undefined
              ? "revoked"
              : grant.expiresAt <= now || grant.uses >= grant.maxUses
                ? "expired"
                : null;
          if (expiredOrRevoked) {
            const remediation = buildActionableRemediation({
              taskId: args.taskId,
              projectId: args.projectId,
              executorId: args.executorId ?? existingTask.executorId,
              errorCode: `GRANT_${expiredOrRevoked.toUpperCase()}`,
              errorMessage: `Capability grant ${grant.grantId} is ${expiredOrRevoked}.`,
            });
            const failed = services.universalLedger.markFailedWithRemediation(
              owner,
              args.projectId,
              args.taskId,
              remediation,
              "FAILED_OR_ACTION_REQUIRED",
              now,
            );
            return {
              decision: `GRANT_${expiredOrRevoked.toUpperCase()}`,
              taskId: failed.taskId,
              stage: failed.stage,
              stageLabel: failed.stageLabel,
              remediation,
            };
          }
          const updated = services.universalLedger.bindApproval(
            owner,
            args.projectId,
            args.taskId,
            {
              grantId: grant.grantId,
              scopeDigest: grant.scopeDigest,
              planId: args.planId ?? grant.planId,
              planSha256: args.planSha256 ?? grant.planSha256,
              executorId: args.executorId ?? existingTask.executorId,
              status: "approved",
              boundAt: now,
              expiresAt: grant.expiresAt,
            },
            now,
          );
          return {
            decision: "APPROVAL_LINKED",
            taskId: updated.taskId,
            stage: updated.stage,
            stageLabel: updated.stageLabel,
            approvalBinding: updated.approvalBinding,
            nextAction: "CALL_EXECUTION_RESUME",
          };
        }

        if (!args.requestBatchScope) {
          throw new Error("Supply approvalRequestId, grantId, or requestBatchScope");
        }

        const batch = args.requestBatchScope;
        // Preserve the explicitly approved task kinds; never drop the scope
        // merely to make a chat Plan approval pass admission.
        const primaryTask =
          batch.capability.endsWith(".exec") ? "project.exec" :
          batch.capability.endsWith(".read") ? "project.read" :
          batch.capability.endsWith(".write") ? "project.write" : undefined;
        const requestTask = batch.tasks?.length
          ? primaryTask && batch.tasks.includes(primaryTask) ? primaryTask
            : primaryTask === "project.exec" && batch.tasks.includes("project.test") ? "project.test"
            : !primaryTask && batch.tasks.length === 1 ? batch.tasks[0] : undefined
          : undefined;
        if (batch.tasks?.length && !requestTask) {
          throw new Error("Task scope must contain a task compatible with the requested capability");
        }
        const req: CapabilityRequest = {
          capability: batch.capability as Capability,
          task: requestTask,
          subjectId: owner,
          projectId: args.projectId,
          profileId: "coka-base",
          path: batch.path,
          command: batch.commandSpecs?.[0],
          title: batch.title ?? `${args.projectId} · 통합 작업 승인`,
          reason: batch.reason ?? `${args.projectId} 프로젝트 Plan 범위 실행 승인`,
          planId: args.planId,
          planSha256: args.planSha256,
          workflowId: args.workflowId,
          taskScope: {
            capabilities: (batch.capabilities ?? [batch.capability]) as Capability[],
            paths: batch.paths ?? [batch.path],
            ...(batch.commandSpecs ? { commandSpecs: batch.commandSpecs } : {}),
            ...(batch.tasks ? { tasks: batch.tasks } : {}),
          },
        };
        const tier = classifyAuthorityTier(req, {
          allowlistedCommands: executionOptions().commands,
        });
        if (args.approvalChannel === "chat-plan-signal") {
          if (args.approvalSignal !== "1") {
            throw new Error("chat-plan-signal requires explicit human approvalSignal='1'");
          }
          if (tier === "hard_deny" || tier === "tier3_core_otp") {
            const remediation = buildActionableRemediation({
              taskId: args.taskId,
              projectId: args.projectId,
              projectRoot: batch.path,
              executorId: args.executorId ?? existingTask.executorId,
              capability: batch.capability,
              errorCode: "CORE_OTP_REQUIRED",
              errorMessage: `Scope is ${tier} and cannot be approved via chat-plan-signal; external human OTP is required.`,
            });
            return {
              decision: tier === "hard_deny" ? "BLOCKED_POLICY" : "APPROVAL_REQUIRED",
              authorityTier: tier,
              externalOtpRequired: tier === "tier3_core_otp",
              reason: remediation.developmentWorkOrder.errorMessage,
              remediation,
            };
          }
          const { pending: chatPending, grant: chatGrant } = services.approvalBroker.approveFromChatPlanSignal(req, now);
          const scopeDigest = services.approvalBroker.pendingScopeDigest(chatPending.request);
          const updated = services.universalLedger.bindApproval(
            owner,
            args.projectId,
            args.taskId,
            {
              approvalRequestId: chatPending.requestId,
              grantId: chatGrant.grantId,
              scopeDigest,
              planId: args.planId,
              planSha256: args.planSha256,
              executorId: args.executorId ?? existingTask.executorId,
              status: "approved",
              boundAt: now,
              expiresAt: chatGrant.expiresAt,
            },
            now,
          );
          return {
            decision: "APPROVAL_LINKED",
            approvalChannel: "chat-plan-signal",
            authorityTier: tier,
            externalOtpRequired: false,
            taskId: updated.taskId,
            stage: updated.stage,
            stageLabel: updated.stageLabel,
            approvalRequestId: chatPending.requestId,
            grantId: chatGrant.grantId,
            expiresAt: chatGrant.expiresAt,
            approvalBinding: updated.approvalBinding,
            nextAction: "CALL_EXECUTION_RESUME",
          };
        }

        const engine = new CapabilityPolicyEngine(getPolicyProfile("coka-base"), services.approvalBroker.activeGrants());
        const decision = engine.evaluatePreview(req);
        if (decision.decision === "DENY") {
          const remediation = buildActionableRemediation({
            taskId: args.taskId,
            projectId: args.projectId,
            projectRoot: batch.path,
            executorId: args.executorId ?? existingTask.executorId,
            capability: batch.capability,
            errorCode: "POLICY_DENIED",
            errorMessage: decision.reason,
          });
          services.universalLedger.markFailedWithRemediation(
            owner,
            args.projectId,
            args.taskId,
            remediation,
            "FAILED_OR_ACTION_REQUIRED",
            now,
          );
          return {
            decision: "BLOCKED_POLICY",
            reason: decision.reason,
            remediation,
          };
        }
        if (decision.decision === "ALLOW" && decision.grantId) {
          const updated = services.universalLedger.bindApproval(
            owner,
            args.projectId,
            args.taskId,
            {
              grantId: decision.grantId,
              planId: args.planId,
              planSha256: args.planSha256,
              executorId: args.executorId ?? existingTask.executorId,
              status: "approved",
              boundAt: now,
            },
            now,
          );
          return {
            decision: "EXISTING_APPROVAL_REUSED",
            taskId: updated.taskId,
            stage: updated.stage,
            stageLabel: updated.stageLabel,
            grantId: decision.grantId,
            remainingUses: decision.remainingUses,
            nextAction: "CALL_EXECUTION_RESUME",
          };
        }

        const pending = services.approvalBroker.requestApproval(req, now);
        const scopeDigest = services.approvalBroker.pendingScopeDigest(pending.request);
        const updated = services.universalLedger.bindApproval(
          owner,
          args.projectId,
          args.taskId,
          {
            approvalRequestId: pending.requestId,
            scopeDigest,
            planId: args.planId,
            planSha256: args.planSha256,
            executorId: args.executorId ?? existingTask.executorId,
            status: "pending",
            boundAt: now,
            expiresAt: pending.expiresAt,
          },
          now,
        );
        return {
          decision: "APPROVAL_REQUIRED",
          taskId: updated.taskId,
          stage: updated.stage,
          stageLabel: updated.stageLabel,
          approvalRequestId: pending.requestId,
          scopeDigest,
          actionDigest: actionDigest(req),
          ...services.approvalBroker.approvalGuidance(
            approvalUrl(config, pending.requestId, services.approvalBroker.serverInstanceId),
            pending.request,
          ),
        };
      }),
  );

  server.registerTool(
    "execution_resume",
    {
      title: "Resume an approved or recovered task once without duplicate replay",
      description:
        "Resume owned task after valid approval/recovery; reconcile transport, executor and grant; no uncertain/dispatched write replay.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal task ID."),
        approvalRequestId: z.string().uuid().optional().describe("Held task approval ID."),
        scopeDigest: z.string().regex(/^[a-f0-9]{64}$/).optional().describe("Bound approval scope digest."),
        projectId: z.string().min(1).max(128).optional().describe("Optional project ID."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveNonIdempotentOpen,
      _meta: authMetadata,
    },
    async ({ taskId, approvalRequestId, scopeDigest, projectId }, extra) =>
      runTool(async () => {
        const owner = subjectId(extra);
        const now = Date.now();
        const record =
          (taskId ? services.universalLedger.getByTaskId(owner, taskId, projectId) : undefined) ??
          (approvalRequestId ? services.universalLedger.findByApprovalRequestId(owner, approvalRequestId) : undefined);

        if (!record) {
          throw new Error("Unknown universal task or approval checkpoint");
        }
        if (record.cancelled) {
          return {
            decision: "TASK_CANCELLED",
            taskId: record.taskId,
            stage: record.stage,
            stageLabel: record.stageLabel,
            automaticReplay: false,
          };
        }

        // 1) Never replay if a transportRequestId already exists on the task!
        if (record.transportRequestId) {
          const existingJob = services.agentcoreBroker.getForSubject(record.transportRequestId, owner);
          const refreshed = existingJob
            ? services.universalLedger.recordExecutionReceipt(
                owner,
                record.projectId,
                record.taskId,
                {
                  transportRequestId: existingJob.requestId,
                  status: existingJob.status,
                  summary: existingJob.result?.summary,
                  output: existingJob.result?.output,
                  changedPaths: existingJob.result?.changedPaths,
                  facts: existingJob.result?.facts,
                  evidencePaths: existingJob.result?.evidencePaths,
                  testsPassed: existingJob.result?.testsPassed,
                  errorCode: existingJob.result?.errorCode,
                  errorMessage: existingJob.result?.errorMessage,
                  uncertainExecution: services.agentcoreBroker.leaseDiagnostics(existingJob).uncertainExecution,
                  recordedAt: now,
                },
                undefined,
                now,
              )
            : record;
          return {
            decision: "RECONCILE_EXISTING_EXECUTION",
            deduplicated: true,
            automaticReplay: false,
            taskId: refreshed.taskId,
            transportRequestId: refreshed.transportRequestId,
            stage: refreshed.stage,
            stageLabel: refreshed.stageLabel,
            executionReceipt: refreshed.executionReceipt,
            canReportCompletion: refreshed.canReportCompletion,
          };
        }

        // 2) Re-check executor registration/revocation/expiry before dispatching.
        if (record.executorId) {
          const exec = services.executorRegistry.getExecutor(record.executorId, now);
          if (!exec || exec.effectiveStatus !== "active") {
            const code = !exec ? "EXECUTOR_NOT_FOUND" : exec.effectiveStatus === "revoked" ? "EXECUTOR_REVOKED" : "EXECUTOR_EXPIRED";
            const remediation = buildActionableRemediation({
              taskId: record.taskId,
              projectId: record.projectId,
              executorId: record.executorId,
              workType: record.workType,
              errorCode: code,
              errorMessage: `Executor ${record.executorId} is ${exec?.effectiveStatus ?? "missing"}.`,
            });
            const failed = services.universalLedger.markFailedWithRemediation(owner, record.projectId, record.taskId, remediation, "FAILED_OR_ACTION_REQUIRED", now);
            return {
              decision: code,
              taskId: failed.taskId,
              stage: failed.stage,
              stageLabel: failed.stageLabel,
              remediation,
              automaticReplay: false,
            };
          }
        }

        // 3) Verify approval status & scope before dispatch.
        const reqId = approvalRequestId ?? record.approvalBinding?.approvalRequestId;
        if (reqId) {
          const pending = services.approvalBroker.getPending(reqId);
          if (!pending || pending.request.subjectId !== owner) {
            throw new Error("Unknown approval request");
          }
          const actualDigest = services.approvalBroker.pendingScopeDigest(pending.request);
          if (scopeDigest && actualDigest !== scopeDigest) {
            throw new Error("Approval scope changed");
          }
          const details = services.approvalBroker.getStatusDetails(reqId)!;
          if (details.status !== "approved" || details.grantStatus !== "active") {
            const errCode =
              details.status === "pending"
                ? "APPROVAL_PENDING"
                : details.status !== "approved"
                  ? `APPROVAL_${details.status.toUpperCase()}`
                  : `APPROVAL_${(details.grantStatus ?? "INACTIVE").toUpperCase()}`;
            const remediation = buildActionableRemediation({
              taskId: record.taskId,
              projectId: record.projectId,
              executorId: record.executorId,
              errorCode: errCode,
              errorMessage: `Approval ${reqId} is not active (status=${details.status}, grantStatus=${details.grantStatus ?? "none"}).`,
            });
            if (details.status !== "pending") {
              services.universalLedger.markFailedWithRemediation(owner, record.projectId, record.taskId, remediation, "FAILED_OR_ACTION_REQUIRED", now);
            }
            return {
              decision: errCode,
              taskId: record.taskId,
              stage: details.status === "pending" ? "APPROVAL_REQUIRED" : "FAILED_OR_ACTION_REQUIRED",
              approvalStatus: details.status,
              grantStatus: details.grantStatus,
              remediation,
              automaticReplay: false,
            };
          }

          // Check if server-side auto-resume already claimed or dispatched this continuation.
          const continuation = services.approvalBroker.nativeContinuation(owner, reqId);
          if (continuation && (continuation.transportRequestId || continuation.claimedAt !== undefined)) {
            if (continuation.transportRequestId) {
              const job = services.agentcoreBroker.getForSubject(continuation.transportRequestId, owner);
              const refreshed = services.universalLedger.recordExecutionReceipt(
                owner,
                record.projectId,
                record.taskId,
                {
                  transportRequestId: continuation.transportRequestId,
                  status: job?.status ?? "queued",
                  summary: job?.result?.summary,
                  output: job?.result?.output,
                  testsPassed: job?.result?.testsPassed,
                  errorCode: job?.result?.errorCode,
                  errorMessage: job?.result?.errorMessage,
                  uncertainExecution: continuation.outcome === "uncertain",
                  recordedAt: now,
                },
                undefined,
                now,
              );
              return {
                decision: "RECONCILE_AUTO_RESUMED_EXECUTION",
                deduplicated: true,
                automaticReplay: false,
                taskId: refreshed.taskId,
                transportRequestId: continuation.transportRequestId,
                stage: refreshed.stage,
                stageLabel: refreshed.stageLabel,
                executionReceipt: refreshed.executionReceipt,
              };
            }
            return {
              decision: "RECONCILE_CLAIMED_CONTINUATION",
              deduplicated: true,
              automaticReplay: false,
              taskId: record.taskId,
              continuation,
            };
          }
        }

        // 4) Dispatch the saved request once.
        const saved = record.savedRequest;
        if (!saved) {
          return {
            decision: "READY_FOR_CALLER_DISPATCH",
            taskId: record.taskId,
            stage: record.stage,
            stageLabel: record.stageLabel,
            approvalBinding: record.approvalBinding,
            automaticReplay: false,
          };
        }

        if (saved.kind === "native" && saved.nativeRequest) {
          const parsedNative = nativeRequestSchema.parse(saved.nativeRequest);
          const dispatchResult = (await submitNativeForSubject(
            config,
            services.agentcoreBroker,
            record.projectId,
            { ...parsedNative, ...(reqId ? { approvalRequestId: reqId } : {}) },
            owner,
            services.approvalBroker, undefined, undefined, services.executorRegistry,
          )) as {
            decision?: string;
            transportRequestId?: string;
            status?: string;
            result?: {
              summary?: string;
              output?: string;
              changedPaths?: string[];
              facts?: string[];
              evidencePaths?: string[];
              testsPassed?: boolean;
              errorCode?: string;
              errorMessage?: string;
            };
          };
          if (dispatchResult.transportRequestId) {
            const updated = services.universalLedger.recordExecutionReceipt(
              owner,
              record.projectId,
              record.taskId,
              {
                transportRequestId: dispatchResult.transportRequestId,
                status: dispatchResult.status ?? "queued",
                summary: dispatchResult.result?.summary,
                output: dispatchResult.result?.output,
                changedPaths: dispatchResult.result?.changedPaths,
                facts: dispatchResult.result?.facts,
                evidencePaths: dispatchResult.result?.evidencePaths,
                testsPassed: dispatchResult.result?.testsPassed,
                errorCode: dispatchResult.result?.errorCode,
                errorMessage: dispatchResult.result?.errorMessage,
                uncertainExecution: false,
                recordedAt: now,
              },
              undefined,
              now,
            );
            return {
              decision: "RESUMED_AND_DISPATCHED",
              taskId: updated.taskId,
              transportRequestId: updated.transportRequestId,
              stage: updated.stage,
              stageLabel: updated.stageLabel,
              executionReceipt: updated.executionReceipt,
              canReportCompletion: false,
              automaticReplay: false,
            };
          }
          return {
            decision: dispatchResult.decision ?? "RESUME_PENDING",
            taskId: record.taskId,
            dispatchResult,
            automaticReplay: false,
          };
        }

        throw new Error("Unsupported saved request kind for execution_resume; dispatch directly with execution_request");
      }),
  );

  server.registerTool(
    "execution_result",
    {
      title: "Read actual execution result, verification receipt, and recovery guidance",
      description:
        "Read output, verification receipt, canReportCompletion and failure/blocker remediation.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal task ID."),
        requestId: z.string().uuid().optional().describe("AgentCore transport request ID."),
        projectId: z.string().min(1).max(128).optional().describe("Optional project ID."),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ taskId, requestId, projectId }, extra) =>
      runTool(() => {
        const owner = subjectId(extra);
        if (!taskId && !requestId) {
          throw new Error("Supply taskId or requestId");
        }
        let record =
          (taskId ? services.universalLedger.getByTaskId(owner, taskId, projectId) : undefined) ??
          (requestId ? services.universalLedger.findByRequestId(owner, requestId) : undefined);

        const approvalId = record?.approvalBinding?.approvalRequestId;
        if (record && approvalId) record = reconcileNativeContinuation(services.approvalBroker,
          services.agentcoreBroker, services.universalLedger, owner, approvalId, record.taskId) ?? record;
        const targetReqId = requestId ?? record?.transportRequestId;
        const job = targetReqId ? services.agentcoreBroker.getForSubject(targetReqId, owner) : undefined;
        if (record && job) {
          const diag = services.agentcoreBroker.leaseDiagnostics(job);
          const remediation =
            job.status === "failed" || job.status === "blocked" || job.result?.testsPassed === false || job.result?.errorCode
              ? buildActionableRemediation({
                  taskId: record.taskId,
                  projectId: record.projectId,
                  projectRoot: job.projectRoot,
                  executorId: record.executorId,
                  workType: record.workType,
                  capability: job.capability,
                  errorCode: job.result?.errorCode,
                  errorMessage: job.result?.errorMessage ?? job.result?.summary ?? `Job ${job.status}`,
                  requestId: job.requestId,
                  executable: job.command?.executable ?? job.nativeRequest?.op === "exec" ? (job.nativeRequest as { executable?: string })?.executable : undefined,
                })
              : undefined;
          record = services.universalLedger.recordExecutionReceipt(
            owner,
            record.projectId,
            record.taskId,
            {
              transportRequestId: job.requestId,
              status: job.status,
              summary: job.result?.summary,
              output: job.result?.output,
              changedPaths: job.result?.changedPaths,
              facts: job.result?.facts,
              evidencePaths: job.result?.evidencePaths,
              testsPassed: job.result?.testsPassed,
              errorCode: job.result?.errorCode,
              errorMessage: job.result?.errorMessage,
              uncertainExecution: diag.uncertainExecution,
              recordedAt: Date.now(),
            },
            remediation,
          );
        }

        if (!record && !job) {
          throw new Error("Unknown taskId or execution request");
        }
        if (!record && job) {
          return {
            requestId: job.requestId,
            projectId: job.projectId,
            status: job.status,
            result: job.result ?? null,
            canReportCompletion: false,
            note: "Task is not yet verified with execution_verify.",
          };
        }
        return {
          taskId: record!.taskId,
          projectId: record!.projectId,
          executorId: record!.executorId ?? null,
          stage: record!.stage,
          stageLabel: record!.stageLabel,
          transportRequestId: record!.transportRequestId ?? null,
          executionReceipt: record!.executionReceipt ?? null,
          verificationReceipt: record!.verificationReceipt ?? null,
          approvalBinding: record!.approvalBinding ?? null,
          canReportCompletion: record!.canReportCompletion,
          remediation: record!.remediation ?? null,
        };
      }),
  );

  server.registerTool(
    "execution_verify",
    {
      title: "Verify actual execution output and completion criteria",
      description:
        "Fail-closed: verify owned receipt, verifier, SHA-256 and CompletionGate as supplied before COMPLETED/canReportCompletion=true.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).describe("Universal task ID."),
        projectId: z.string().min(1).max(128).describe("Project ID."),
        requestId: z.string().uuid().optional().describe("Primary execution transport request ID."),
        verifierRequestId: z.string().uuid().optional().describe("Verifier command receipt ID."),
        expectedSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("Expected SHA-256 of verified file/output."),
        requireTestsPassed: z.boolean().default(true).describe("If present, testsPassed != false, returncode=0."),
        completionTaskId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/).optional().describe("Optional CompletionGate taskId."),
        completionCheckId: z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/).optional().describe("Optional CompletionGate checkId."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveIdempotentClosed,
      _meta: authMetadata,
    },
    async (args, extra) =>
      runTool(() => {
        const owner = subjectId(extra);
        const now = Date.now();
        let record = services.universalLedger.getByTaskId(owner, args.taskId, args.projectId);
        const primaryReqId = args.requestId ?? record?.transportRequestId;
        if (!primaryReqId) {
          throw new Error("execution_verify requires a real transport requestId");
        }
        const job = services.agentcoreBroker.getForSubject(primaryReqId, owner);
        if (!job && args.projectId==="connector" && args.requestId && args.requireTestsPassed &&
            !args.verifierRequestId && !args.expectedSha256 && !args.completionTaskId && !args.completionCheckId) {
          const result=reconcileRelease(services.universalLedger,owner,args.taskId,primaryReqId,
            services.approvalBroker.releaseEvidenceForTransport(owner,primaryReqId),dirname(config.oauthStateFile),now);
          if(result)return result;
        }
        if (!job || job.projectId !== args.projectId) {
          throw new Error("Execution request not owned by caller or project mismatch");
        }
        if (!record) {
          record = services.universalLedger.upsertTask({
            taskId: args.taskId,
            subjectId: owner,
            projectId: args.projectId,
            backend: job.backend,
            deviceId: job.deviceId,
            stage: "VERIFYING",
          });
        }
        const diag = services.agentcoreBroker.leaseDiagnostics(job);
        record = services.universalLedger.recordExecutionReceipt(
          owner,
          args.projectId,
          args.taskId,
          {
            transportRequestId: job.requestId,
            status: job.status,
            summary: job.result?.summary,
            output: job.result?.output,
            changedPaths: job.result?.changedPaths,
            facts: job.result?.facts,
            evidencePaths: job.result?.evidencePaths,
            testsPassed: job.result?.testsPassed,
            errorCode: job.result?.errorCode,
            errorMessage: job.result?.errorMessage,
            uncertainExecution: diag.uncertainExecution,
            recordedAt: now,
          },
          undefined,
          now,
        );

        if (job.status === "queued" || job.status === "leased") {
          return {
            decision: "EXECUTION_STILL_RUNNING",
            taskId: record.taskId,
            stage: record.stage,
            stageLabel: record.stageLabel,
            canReportCompletion: false,
            nextAction: "CALL_EXECUTION_WAIT_THEN_VERIFY",
          };
        }

        const failures: string[] = [];
        if (job.status !== "completed") failures.push(`status=${job.status}`);
        if (diag.uncertainExecution) failures.push("uncertainExecution=true");
        if (job.result?.errorCode) failures.push(`errorCode=${job.result.errorCode}`);
        if (job.result?.deniedActions?.length) failures.push(`deniedActions=${job.result.deniedActions.join(",")}`);
        if (args.requireTestsPassed && job.result?.testsPassed === false) failures.push("testsPassed=false");

        if (args.requireTestsPassed && job.nativeRequest?.op === "exec" && job.result?.output) {
          try {
            const parsedOut = JSON.parse(job.result.output) as Record<string, unknown>;
            if (typeof parsedOut.returncode === "number" && parsedOut.returncode !== 0) {
              failures.push(`returncode=${parsedOut.returncode}`);
            }
            if (parsedOut.timedOut === true) failures.push("timedOut=true");
            if (parsedOut.cancelled === true) failures.push("cancelled=true");
          } catch {
            // non-JSON output handled by testsPassed
          }
        }

        if (args.verifierRequestId) {
          const vJob = services.agentcoreBroker.getForSubject(args.verifierRequestId, owner);
          if (!vJob || vJob.projectId !== args.projectId) {
            failures.push("verifier_request_unavailable");
          } else if (vJob.status !== "completed" || vJob.result?.testsPassed !== true || vJob.result?.errorCode) {
            failures.push(`verifier_failed:${vJob.status}:${vJob.result?.errorCode ?? "testsPassed=false"}`);
          }
        }

        let observedSha256: string | undefined;
        if (args.expectedSha256) {
          observedSha256 = extractSha256FromJob(job);
          if (!observedSha256 || observedSha256 !== args.expectedSha256.toLowerCase()) {
            failures.push(`sha256_mismatch:expected=${args.expectedSha256.toLowerCase()},observed=${observedSha256 ?? "none"}`);
          }
        }

        if (args.completionTaskId && args.completionCheckId && completionGate) {
          try {
            const cg = completionGate.handle(
              owner,
              args.projectId,
              {
                action: "advance",
                taskId: args.completionTaskId,
                checkId: args.completionCheckId,
                requestId: args.verifierRequestId ?? primaryReqId,
              },
              services.agentcoreBroker,
            );
            if (!cg.canReportCompletion && cg.nextAction === "FINISH_TASK") {
              completionGate.handle(
                owner,
                args.projectId,
                { action: "finish", taskId: args.completionTaskId },
                services.agentcoreBroker,
              );
            }
          } catch (err) {
            failures.push(`completion_gate:${err instanceof Error ? err.message : String(err)}`);
          }
        }

        if (failures.length > 0) {
          const remediation = buildActionableRemediation({
            taskId: args.taskId,
            projectId: args.projectId,
            projectRoot: job.projectRoot,
            executorId: record.executorId,
            workType: record.workType,
            capability: job.capability,
            errorCode: job.result?.errorCode ?? "VERIFICATION_FAILED",
            errorMessage: `Verification failed: ${failures.join("; ")}`,
            requestId: job.requestId,
          });
          const recovering = services.universalLedger.recordVerification(
            owner,
            args.projectId,
            args.taskId,
            {
              verifiedAt: now,
              verifierKind: args.verifierRequestId ? "native_command" : args.expectedSha256 ? "file_sha256" : "result_assertion",
              verifierRequestId: args.verifierRequestId,
              expectedSha256: args.expectedSha256?.toLowerCase(),
              observedSha256,
              checksPassed: false,
              details: failures.join("; "),
            },
            remediation,
            now,
          );
          return {
            decision: "VERIFICATION_FAILED",
            taskId: recovering.taskId,
            stage: recovering.stage,
            stageLabel: recovering.stageLabel,
            verificationReceipt: recovering.verificationReceipt,
            canReportCompletion: false,
            remediation,
          };
        }

        const verified = services.universalLedger.recordVerification(
          owner,
          args.projectId,
          args.taskId,
          {
            verifiedAt: now,
            verifierKind: args.verifierRequestId
              ? "native_command"
              : args.expectedSha256
                ? "file_sha256"
                : args.completionTaskId
                  ? "completion_gate"
                  : job.workflowAction === "verify"
                    ? "cpaa_verify"
                    : "result_assertion",
            verifierRequestId: args.verifierRequestId,
            expectedSha256: args.expectedSha256?.toLowerCase(),
            observedSha256,
            checksPassed: true,
            details: "All execution and verification criteria satisfied.",
          },
          undefined,
          now,
        );
        return {
          decision: "VERIFIED_COMPLETE",
          taskId: verified.taskId,
          stage: verified.stage,
          stageLabel: verified.stageLabel,
          verificationReceipt: verified.verificationReceipt,
          executionReceipt: verified.executionReceipt,
          canReportCompletion: verified.canReportCompletion,
        };
      }),
  );

  server.registerTool(
    "execution_cancel",
    {
      title: "Cancel an owned execution request or universal task",
      description:
        "Cancel owned queued/leased job and linked task/gate; no resume.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal task ID."),
        requestId: z.string().uuid().optional().describe("AgentCore transport request ID."),
        projectId: z.string().min(1).max(128).optional().describe("Optional project ID."),
        reason: z.string().max(300).default("cancelled_by_caller").describe("Cancellation reason."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveIdempotentClosed,
      _meta: authMetadata,
    },
    async ({ taskId, requestId, projectId, reason }, extra) =>
      runTool(() => {
        const owner = subjectId(extra);
        if (!taskId && !requestId) {
          throw new Error("Supply taskId or requestId");
        }
        const record =
          (taskId ? services.universalLedger.getByTaskId(owner, taskId, projectId) : undefined) ??
          (requestId ? services.universalLedger.findByRequestId(owner, requestId) : undefined);
        const targetReqId = requestId ?? record?.transportRequestId;
        const job = targetReqId ? services.agentcoreBroker.cancelForSubject(targetReqId, owner) : undefined;
        let updatedTask = record;
        if (record) {
          updatedTask = services.universalLedger.markCancelled(owner, record.projectId, record.taskId, reason);
        }
        if (taskId && projectId && completionGate) {
          try {
            completionGate.handle(owner, projectId, { action: "cancel", taskId }, services.agentcoreBroker);
          } catch {
            // task may not be registered in completionGate
          }
        }
        return {
          decision: "CANCELLED",
          taskId: updatedTask?.taskId ?? taskId ?? null,
          stage: updatedTask?.stage ?? "FAILED_OR_ACTION_REQUIRED",
          stageLabel: updatedTask?.stageLabel ?? "실패 또는 사용자 조치 필요",
          requestId: job?.requestId ?? targetReqId ?? null,
          jobStatus: job?.status ?? null,
          cancelRequested: Boolean(job?.cancelRequested),
          canReportCompletion: false,
        };
      }),
  );

  server.registerTool(
    "executor_revoke",
    {
      title: "Revoke caller-owned grant or inspect operator executor revocation",
      description:
        "Revoke owned grant; executor revocation requires authenticated operator, tool only returns command.",
      inputSchema: {
        grantId: z.string().uuid().optional().describe("Owned grant ID to revoke now."),
        executorId: z.string().regex(/^[a-z0-9][a-z0-9_.-]{1,63}$/).optional().describe("Executor for operator revocation."),
        reason: z.string().max(300).default("operator_revoked").describe("Revocation reason."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveIdempotentClosed,
      _meta: authMetadata,
    },
    async ({ grantId, executorId, reason }, extra) =>
      runTool(() => {
        if (!grantId && !executorId) {
          throw new Error("Supply grantId or executorId");
        }
        const revokedGrant = grantId
          ? services.approvalBroker.revokeBySubject(grantId, subjectId(extra))
          : undefined;
        if (!executorId) {
          return {
            decision: "GRANT_REVOKED",
            grantId: revokedGrant!.grantId,
            revokedAt: revokedGrant!.revokedAt,
          };
        }
        const exec = services.executorRegistry.getExecutor(executorId);
        return {
          decision: "OPERATOR_AUTH_REQUIRED",
          executorRevokedByAgent: false,
          ...(revokedGrant ? { revokedGrantId: revokedGrant.grantId, grantRevokedAt: revokedGrant.revokedAt } : {}),
          executorId,
          currentStatus: exec?.effectiveStatus ?? "NOT_FOUND",
          operatorCommand: `python3 -B scripts/coka_executor_admin.py revoke --executor-id ${executorId} --reason ${JSON.stringify(reason)}`,
          operatorWebUrl: operatorExecutorsUrl(config),
          reason: "Privilege separation: only an authenticated operator may revoke or re-register an enrolled executor.",
        };
      }),
  );

  server.registerTool(
    "execution_build_deploy",
    {
      title: "Run CPAA/AGY project or Coka release build and deploy",
      description:
        "Registered build/deploy or single-use human-approved Coka prepare/deploy via CPAA/AGY; active executor and bound deployment approval required.",
      inputSchema: {
        targetKind: z.enum(["project", "coka_release"]).default("project").describe("General project or Coka release."),
        action: z.enum(["build", "deploy", "build_and_deploy"]).default("build_and_deploy").describe("Pipeline action to perform."),
        projectId: z.string().min(1).max(128).describe("Registered project ID."),
        path: z.string().optional().describe("Canonical project root path."),
        executorId: z.string().regex(/^[a-z0-9][a-z0-9_.-]{1,63}$/).optional().describe("Executor; default exec-mac-cpaa-agy or exec-mac-cdh-release."),
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional().describe("Universal ledger task ID."),
        idempotencyKey: z.string().min(1).max(128).optional().describe("Idempotency key; prevents replay."),
        planId: z.string().min(1).max(255).optional().describe("Canonical plan basename."),
        planSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("Canonical plan SHA-256."),
        workflowId: z.string().regex(/^wf-[A-Za-z0-9_-]{1,90}$/).optional().describe("Optional CPAA workflow ID."),
        testIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Manifest test IDs to run before build."),
        buildIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Manifest build IDs."),
        deployIds: z.array(z.string().min(1).max(256)).max(100).optional().describe("Manifest deploy IDs."),
        pipelineOnly: z.boolean().default(true).describe("Registered pipeline; no AGY edits."),
        approvalRequestId: z.string().uuid().optional().describe("Approved Coka approval request ID."),
        approvalSignal: z.literal("1").optional().describe("Human Plan '1': general only, not coka_release."),
        batch: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("CDH batch digest; coka_release required."),
        handoffSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("CDH handoff SHA-256; coka_release required."),
        releaseTag: z.string().regex(/^r-[a-f0-9]{16}$/).optional().describe("Immutable tag; required for coka_release."),
        releaseFingerprint: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("Release fingerprint; required for coka_release."),
        timeoutSec: z.number().int().min(1).max(3600).default(1800).describe("Execution timeout in seconds."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveNonIdempotentOpen,
      _meta: authMetadata,
    },
    async (input, extra) =>
      runTool(async () => {
        const owner = subjectId(extra);
        const now = Date.now();
        const isCokaRelease = input.targetKind === "coka_release";
        const resolvedExecutorId = input.executorId ?? (isCokaRelease ? "exec-mac-cdh-release" : "exec-mac-cpaa-agy");
        const taskName = isCokaRelease
          ? "coka.release"
          : input.action === "build"
            ? "project.build"
            : "project.deploy";
        const capability = isCokaRelease ? "host.exec" : input.action === "build" ? "host.exec" : "host.write";
        const workType = isCokaRelease ? "docker_container_deploy" : "build_test_debug";
        const trackedTaskId = input.taskId ?? `bld-${randomUUID().slice(0, 12)}`;

        if (input.idempotencyKey) {
          const dup = services.universalLedger.checkDuplicate(owner, input.projectId, input.idempotencyKey);
          if (dup.duplicate && dup.record) {
            return {
              decision: "DEDUPLICATED_EXISTING_TASK",
              taskId: dup.record.taskId,
              stage: dup.record.stage,
              stageLabel: dup.record.stageLabel,
              transportRequestId: dup.record.transportRequestId ?? null,
              canReportCompletion: dup.record.canReportCompletion,
            };
          }
        }

        const eligibility = services.executorRegistry.evaluateEligibility(
          {
            executorId: resolvedExecutorId,
            backend: "agentcore.antigravity",
            projectId: input.projectId,
            path: input.path,
            capability,
            task: taskName,
            workType,
          },
          services.agentcoreBroker.activeDevices(),
          services.health,
          services.circuits,
          now,
        );

        services.universalLedger.upsertTask({
          taskId: trackedTaskId,
          subjectId: owner,
          projectId: input.projectId,
          workType,
          executorId: resolvedExecutorId,
          backend: "agentcore.antigravity",
          planId: input.planId,
          planSha256: input.planSha256,
          idempotencyKey: input.idempotencyKey,
          stage: "PREFLIGHT",
        });

        if (eligibility.decision !== "ELIGIBLE" && eligibility.decision !== "UNSEEDED_LEGACY_COMPAT") {
          const remediation = buildActionableRemediation({
            taskId: trackedTaskId,
            projectId: input.projectId,
            projectRoot: input.path,
            executorId: resolvedExecutorId,
            workType,
            capability,
            errorCode: eligibility.decision,
            errorMessage: eligibility.reason,
          });
          services.universalLedger.markFailedWithRemediation(owner, input.projectId, trackedTaskId, remediation);
          return {
            decision: eligibility.decision,
            taskId: trackedTaskId,
            executorId: resolvedExecutorId,
            reason: eligibility.reason,
            remediation,
            canReportCompletion: false,
          };
        }

        if (isCokaRelease) {
          if (input.projectId !== "connector") {
            throw new Error("coka_release requires projectId='connector'");
          }
          if (!input.batch || !input.handoffSha256 || !input.releaseTag || !input.releaseFingerprint) {
            throw new Error("coka_release requires batch, handoffSha256, releaseTag, and releaseFingerprint");
          }
          if(input.releaseTag!=="r-"+input.releaseFingerprint.toLowerCase().slice(0,16))
            throw new Error("RELEASE_TAG_FINGERPRINT_MISMATCH");
          if(eligibility.executor?.executorId!=="exec-mac-cdh-release" ||
             eligibility.executor.perReleaseHumanApprovalRequired!==true)
            throw new Error("RELEASE_EXECUTOR_NOT_APPROVED");
          const releaseAction = input.action === "build" ? "prepare" : "deploy";
          const cdhSubcmd = releaseAction === "prepare" ? "cpaa-prepare" : "cpaa-deploy";
          const approvalRequest = {
            subjectId: owner,
            projectId: "connector",
            profileId: "coka-base",
            capability: "host.exec" as const,
            task: "coka.release",
            planId: input.releaseTag,
            planSha256: input.releaseFingerprint.toLowerCase(),
            command: { executable: "coka_deployment_hub.py", args: [cdhSubcmd, input.batch, input.handoffSha256] },
            reason: `Single-use CPAA Coka ${releaseAction} (${input.releaseTag}, batch=${input.batch.slice(0, 12)})`,
          };
          const priorRelease=services.approvalBroker.releaseEvidenceForScope(owner,input.releaseTag,
            input.releaseFingerprint.toLowerCase(),input.batch.toLowerCase(),input.handoffSha256.toLowerCase(),releaseAction);
          if(priorRelease) return {decision:"RECONCILE_EXISTING_EXECUTION",automaticReplay:false,
            transportRequestId:priorRelease.transportRequestId,releaseExecutionEvidence:priorRelease};
          const explicitId=input.approvalRequestId;
          const existing=explicitId ? services.approvalBroker.getPending(explicitId)
            : services.approvalBroker.activeExactApproval(approvalRequest,now);
          if (explicitId && (!existing || existing.request.subjectId!==owner ||
            services.approvalBroker.pendingScopeDigest(existing.request)!==services.approvalBroker.pendingScopeDigest(approvalRequest)))
            throw new Error("RELEASE_APPROVAL_SCOPE_MISMATCH");
          const existingId=existing?.requestId;
          if (existingId) {
            const evidence=services.approvalBroker.releaseExecutionEvidence(owner,existingId);
            const claim=services.approvalBroker.releaseClaim(owner,existingId);
            if (evidence || claim) return {decision:"RECONCILE_EXISTING_EXECUTION",automaticReplay:false,
              transportRequestId:evidence?.transportRequestId??claim?.transportRequestId,
              releaseExecutionEvidence:evidence,releaseClaim:claim};
            const details=services.approvalBroker.getStatusDetails(existingId,now)!;
            if (details.status!=="approved" || details.grantStatus!=="active") {
              return {...details,decision:details.status==="pending"?"APPROVAL_REQUIRED":"RELEASE_APPROVAL_INACTIVE",
                taskId:trackedTaskId,automaticReplay:false};
            }
          }
          if (!existingId) {
            const pending = services.approvalBroker.requestApproval(approvalRequest);
            const details = services.approvalBroker.getStatusDetails(pending.requestId)!;
            services.universalLedger.bindApproval(owner, "connector", trackedTaskId, {
              approvalRequestId: pending.requestId,
              scopeDigest: services.approvalBroker.pendingScopeDigest(pending.request),
              executorId: resolvedExecutorId,
              status: "pending",
              boundAt: now,
              expiresAt: pending.expiresAt,
            });
            return {
              ...details,
              taskId: trackedTaskId,
              decision: "APPROVAL_REQUIRED",
              executorId: resolvedExecutorId,
              approvalUrl: `${config.publicUrl ?? `http://${config.host}:${config.port}`}/approvals/${pending.requestId}`,
            };
          }

          if (services.agentcoreBroker.maintenanceStatus(now).active)
            return {decision:"MAINTENANCE_DRAIN_DEFERRED",automaticReplay:false};
          const grant=services.approvalBroker.claimCokaReleaseGrant(owner,existingId,approvalRequest,now);
          const job = services.agentcoreBroker.enqueue({
            subjectId: owner,
            backend: "agentcore.antigravity",
            projectId: "connector",
            task: "coka.release",
            capability: "host.exec",
            path: input.path,
            actionDigest: createHash("sha256").update(JSON.stringify(approvalRequest)).digest("hex"),
            probeRequired: false,
            planId: input.releaseTag,
            planSha256: input.releaseFingerprint.toLowerCase(),
            timeoutSec: input.timeoutSec,
            cokaReleaseApproval: {
              grantId: grant.grantId,
              approvalRequestId: existingId,
              subjectId: owner,
              action: releaseAction,
              tag: input.releaseTag,
              fingerprint: input.releaseFingerprint.toLowerCase(),
              batch: input.batch.toLowerCase(),
              handoffSha256: input.handoffSha256.toLowerCase(),
              expiresAt: grant.expiresAt,
            },
          },now,eligibility.executor?.deviceId);
          services.approvalBroker.retainReleaseExecutionEvidence(job);
          services.universalLedger.recordExecutionReceipt(owner, "connector", trackedTaskId, {
            transportRequestId: job.requestId,
            status: job.status,
            uncertainExecution: false,
            recordedAt: now,
          });
          return {
            decision: "DISPATCHED",
            taskId: trackedTaskId,
            executorId: resolvedExecutorId,
            transportRequestId: job.requestId,
            transportStatus: job.status,
            waitRecommendedTool: "execution_wait",
          };
        }

        // General project CPAA/AGY build & deploy
        const approvalRequest = {
          subjectId: owner,
          projectId: input.projectId,
          profileId: "coka-base",
          capability: capability as "host.exec" | "host.write",
          task: taskName,
          path: input.path,
          planId: input.planId,
          planSha256: input.planSha256,
          workflowId: input.workflowId,
          reason: `CPAA/AGY ${input.action} on ${input.projectId}`,
        };
        const projectTier = classifyAuthorityTier(approvalRequest, {
          allowlistedCommands: executionOptions().commands,
        });
        const scopeAutoAllowed = Boolean(
          eligibility.matchedScope?.autoAllowWithinRegisteredScope &&
          !eligibility.matchedScope?.requiresPlanOrOtpForMutation &&
          projectTier === "tier1_auto",
        );
        const pendingGrant = input.approvalRequestId
          ? (() => {
              const p = services.approvalBroker.getPending(input.approvalRequestId!);
              return p && p.request.subjectId === owner && p.grantId
                ? services.approvalBroker.getGrant(p.grantId)
                : undefined;
            })()
          : undefined;
        let grant = pendingGrant ?? services.approvalBroker.findActiveMatchingGrant(approvalRequest, now)?.grant;
        if (
          !scopeAutoAllowed &&
          (!grant || grant.revokedAt !== undefined || grant.expiresAt <= now) &&
          input.approvalSignal === "1" &&
          input.planId &&
          input.planSha256 &&
          projectTier !== "tier3_core_otp" &&
          projectTier !== "hard_deny"
        ) {
          grant = services.approvalBroker.approveFromChatPlanSignal(approvalRequest, now).grant;
        }
        if (!scopeAutoAllowed && (!grant || grant.revokedAt !== undefined || grant.expiresAt <= now)) {
          const pending = services.approvalBroker.requestApproval(approvalRequest);
          const details = services.approvalBroker.getStatusDetails(pending.requestId)!;
          services.universalLedger.bindApproval(owner, input.projectId, trackedTaskId, {
            approvalRequestId: pending.requestId,
            scopeDigest: services.approvalBroker.pendingScopeDigest(pending.request),
            planId: input.planId,
            planSha256: input.planSha256,
            executorId: resolvedExecutorId,
            status: "pending",
            boundAt: now,
            expiresAt: pending.expiresAt,
          });
          return {
            ...details,
            taskId: trackedTaskId,
            decision: "APPROVAL_REQUIRED",
            authorityTier: projectTier,
            approvalChannelHint: projectTier === "tier3_core_otp" ? "telegram-totp" : "chat-plan-signal",
            executorId: resolvedExecutorId,
            approvalUrl: `${config.publicUrl ?? `http://${config.host}:${config.port}`}/approvals/${pending.requestId}`,
          };
        }

        const job = services.agentcoreBroker.enqueue({
          subjectId: owner,
          backend: "agentcore.antigravity",
          projectId: input.projectId,
          task: taskName,
          capability,
          path: input.path,
          actionDigest: createHash("sha256").update(JSON.stringify(approvalRequest)).digest("hex"),
          probeRequired: false,
          planId: input.planId,
          planSha256: input.planSha256,
          workflowId: input.workflowId,
          workflowAction: input.workflowId ? "run" : undefined,
          approvalSignal: input.planSha256 ? "1" : undefined,
          testIds: input.testIds,
          buildIds: input.buildIds,
          deployIds: input.deployIds,
          pipelineOnly: input.pipelineOnly,
          timeoutSec: input.timeoutSec,
        });
        services.universalLedger.recordExecutionReceipt(owner, input.projectId, trackedTaskId, {
          transportRequestId: job.requestId,
          status: job.status,
          uncertainExecution: false,
          recordedAt: now,
        });
        return {
          decision: "DISPATCHED",
          taskId: trackedTaskId,
          executorId: resolvedExecutorId,
          transportRequestId: job.requestId,
          transportStatus: job.status,
          waitRecommendedTool: "execution_wait",
        };
      }),
  );
}
