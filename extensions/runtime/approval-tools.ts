import {principalCapabilityAdvice,principalApprovalEligible,principalApprovalProfile} from "./principal-policy.js";
import { authenticatedSubject } from "../../src/auth.js";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as z from "zod/v4";

import { isReceiptWorkspaceTask, describeApprovalRequest, type ApprovalBroker, type PendingApproval } from "./approval-broker.js";
import type { AgentCoreJob } from "./agentcore-types.js";
/** Structural broker/ledger boundaries; 본체 이식 시 실제 클래스가 그대로 맞는다. */
export interface AgentCoreBrokerLike { getForSubject(requestId: string, subjectId: string): AgentCoreJob | undefined }
export interface UniversalExecutionLedgerLike { findUniqueNativeTaskForApproval(owner: string, requestId: string): { transportRequestId?: string; taskId?: string; stage?: string; canReportCompletion?: boolean } | undefined }
export interface ApprovalNativeHooks {
  bindNativeTaskScope?: (broker: AgentCoreBrokerLike, request: CapabilityRequest) => CapabilityRequest;
  ordinaryNativeCapabilityAdvice?: (broker: AgentCoreBrokerLike, approvals: ApprovalBroker, request: CapabilityRequest) => Record<string, unknown> | undefined;
  reconcileNativeContinuation?: (broker: ApprovalBroker, agentcore: AgentCoreBrokerLike, ledger: UniversalExecutionLedgerLike | undefined, owner: string, requestId: string) => { transportRequestId?: string; taskId?: string; stage?: string; canReportCompletion?: boolean } | undefined;
}


import {
  CapabilityPolicyEngine,
  type Capability,
  type CapabilityRequest,
} from "./capability-policy.js";
import { actionDigest } from "./capability-ticket.js";
import { resolveEffectiveTask } from "./execution-core.js";
import { loadSignedOwnerApprovalEvidence, readOwnerApprovalMountConfig, verifyOwnerApproval, type OwnerApprovalEvidence,
  type OwnerApprovalLedgerSnapshot, type OwnerApprovalRecord, type TrustedOwnerKey } from "./owner-approval-verifier.js";

/** Independent, operator-wired read-only source. Never read a key or signature
 * from MCP request parameters, a Buzz message, or an unsigned caller file. */
export type OwnerApprovalEvidenceSource = (approvalId: string) => {
  record: unknown; signature: unknown; pinnedOwner: TrustedOwnerKey;
  ledger?: OwnerApprovalLedgerSnapshot;
} | undefined;
import type { AppConfig } from "./config.js";
import { getPolicyProfile } from "./policy-profiles.js";
import { runTool } from "../../src/tool-result.js";
import { compactApprovalReply, responseDetailSchema } from "./response-profile.js";
import { TOOL_ANNOTATIONS, toolAuthMetadata } from "../../src/tool-metadata.js";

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
]).describe("Requested capability.");

const subjectId = authenticatedSubject;

function approvalUrl(config: AppConfig, requestId: string, serverInstanceId: string): string {
  const base = config.publicUrl
    ? `${config.publicUrl}/approvals/${encodeURIComponent(requestId)}`
    : `/approvals/${encodeURIComponent(requestId)}`;
  return `${base}?serverInstanceId=${encodeURIComponent(serverInstanceId)}`;
}

// Shared server-side verification; independent evidence is never a grant.
export function createOwnerApprovalVerifier(broker: ApprovalBroker, ownerEvidenceSource?: OwnerApprovalEvidenceSource) {
  // Server process configuration only. Disabled unless both independent operator
  // settings are present. No approval or identity privileges are derived from it.
  const evidenceDirectory = process.env.COKA_OWNER_APPROVAL_EVIDENCE_DIR;
  const ownerSpkiPin = process.env.COKA_OWNER_APPROVAL_PUBLIC_KEY_SHA256;
  function evidenceConfig(): {directory:string;pin:string} | undefined {
    if (evidenceDirectory || ownerSpkiPin)
      return evidenceDirectory && ownerSpkiPin ? {directory:evidenceDirectory,pin:ownerSpkiPin} : undefined;
    // Only the already-deployed, operator-owned, read-only principal mount.
    // No caller path and no fallback to the workspace.
    if (process.env.COKA_PRINCIPAL_POLICY_FILE !== "/etc/coka/principal/principal-policy.json") return undefined;
    return readOwnerApprovalMountConfig("/etc/coka/principal");
  }

  // Separate independent owner-signature evidence from the broker's OTP receipt.
  // This path is diagnostic only; the existing broker remains the sole authority
  // for grant matching, policy checks and atomic consumption.
  function ownerEvidence(pending: PendingApproval): OwnerApprovalEvidence {
    const deny = (reason: string): OwnerApprovalEvidence => ({decision:"DENY",reason,authority:"none"});
    const req = pending.request;
    const now = Date.now();
    const details = broker.getStatusDetails(pending.requestId, now);
    if (details?.status !== "approved" || details.grantStatus !== "active" || !details.grantId)
      return deny("BROKER_APPROVAL_NOT_ACTIVE");
    const grant = broker.getGrant(details.grantId);
    if (!grant || grant.issuedBy !== "human" || grant.subjectId !== req.subjectId ||
        grant.projectId !== req.projectId || grant.revokedAt !== undefined)
      return deny("BROKER_GRANT_MISMATCH");
    // Device-bound native actions use their registered device ID; other actions
    // use the exact stored path/network target. Scope/action digests bind all
    // additional paths, commands and plan fields. No caller-supplied override.
    const targetId = req.nativeBinding?.deviceId ?? req.path ?? req.networkTarget;
    if (!targetId) return deny("TARGET_UNAVAILABLE");
    try {
      const cfg = ownerEvidenceSource ? undefined : evidenceConfig();
      const evidenceSource: OwnerApprovalEvidenceSource | undefined = ownerEvidenceSource ?? (cfg
        ? (id:string) => loadSignedOwnerApprovalEvidence(id,cfg.directory,cfg.pin) : undefined);
      if (!evidenceSource) return deny("OWNER_SIGNED_LEDGER_UNAVAILABLE");
      const evidence = evidenceSource(pending.requestId);
      if (!evidence) return deny("OWNER_SIGNED_RECORD_UNAVAILABLE");
      // Mutable usage/revocation must always come from the existing broker, not
      // from the immutable owner-signed file. Reconstruct all record bindings.
      const record: OwnerApprovalRecord = {version:1,approvalId:pending.requestId,
        ownerKeyId:evidence.pinnedOwner.keyId,subjectId:req.subjectId,projectId:req.projectId,
        targetId,scopeDigest:broker.pendingScopeDigest(req),actionDigest:actionDigest(req),
        issuedAt:grant.issuedAt,expiresAt:grant.expiresAt,maxUses:grant.maxUses};
      const ledger: OwnerApprovalLedgerSnapshot = {...record,status:"approved",revoked:false,uses:grant.uses};
      if ("ledger" in evidence && evidence.ledger &&
          (evidence.ledger.issuedAt !== ledger.issuedAt || evidence.ledger.expiresAt !== ledger.expiresAt ||
          evidence.ledger.maxUses !== ledger.maxUses || evidence.ledger.uses !== ledger.uses ||
          evidence.ledger.status !== ledger.status || evidence.ledger.revoked !== ledger.revoked))
        return deny("BROKER_LEDGER_MISMATCH");
      return verifyOwnerApproval({...evidence, expected:record, ledger, now});
    } catch { return deny("OWNER_SIGNED_LEDGER_UNAVAILABLE"); }
  }

  return {ownerEvidence,evidenceConfig};
}

export function registerApprovalTools(
  server: McpServer,
  config: AppConfig,
  broker: ApprovalBroker,
  agentcoreBroker?: AgentCoreBrokerLike,
  ownerEvidenceSource?: OwnerApprovalEvidenceSource,
  universalLedger?: UniversalExecutionLedgerLike,
  nativeHooks?: ApprovalNativeHooks,
): void {
  const authMetadata = toolAuthMetadata(config);
  const {ownerEvidence,evidenceConfig} = createOwnerApprovalVerifier(broker,ownerEvidenceSource);

  // Review data for collapsed in-chat cards. It is not a decision token or
  // an authorization channel. Only project-owned status handlers return it.
  function approvalReview(pending: PendingApproval) {
    const req=pending.request;
    const specs=req.taskScope?.commandSpecs??(req.command?[req.command]:[]);
    return {...describeApprovalRequest(req),projectId:req.projectId,
      planId:req.planId,capabilities:req.taskScope?.capabilities??[req.capability],
      commandCount:specs.length,executables:[...new Set(specs.map(c=>c.executable))],
      scopeDigest:broker.pendingScopeDigest(req),requestId:pending.requestId,
      expiresAt:pending.expiresAt,collapsedByDefault:true,
      inlineDecisionAvailable:false,reviewOnly:true};
  }

  // The requesting client may relay a draft to the operator. It is unsigned,
  // review-only and must be compared to the operator's authenticated approval
  // details before any independent owner signature is made.
  function ownerSigningDraft(pending: PendingApproval) {
    let cfg: {directory:string;pin:string} | undefined;
    try { cfg = evidenceConfig(); } catch { return undefined; }
    if (!cfg || !/^[a-f0-9]{64}$/.test(cfg.pin)) return undefined;
    const now = Date.now();
    const req = pending.request;
    const details = broker.getStatusDetails(pending.requestId,now);
    if (details?.status !== "approved" || details.grantStatus !== "active" || !details.grantId) return undefined;
    const grant = broker.getGrant(details.grantId);
    const targetId = req.nativeBinding?.deviceId ?? req.path ?? req.networkTarget;
    if (!grant || grant.issuedBy !== "human" || grant.subjectId !== req.subjectId ||
        grant.projectId !== req.projectId || grant.revokedAt !== undefined || !targetId || targetId.length>256)
      return undefined;
    const record: OwnerApprovalRecord = {version:1,approvalId:pending.requestId,ownerKeyId:cfg.pin,
      subjectId:req.subjectId,projectId:req.projectId,targetId,scopeDigest:broker.pendingScopeDigest(req),
      actionDigest:actionDigest(req),issuedAt:grant.issuedAt,expiresAt:grant.expiresAt,maxUses:grant.maxUses};
    return {record,reviewOnly:true,authority:"none"};
  }

  // Read-only projection of the already owned continuation. Do not dispatch,
  // consume a grant, or claim that a new ChatGPT turn has been activated.
  function continuationReceipt(owner: string, requestId: string) {
    let continuation = broker.nativeContinuation(owner, requestId);
    const transportRequestId = continuation?.transportRequestId;
    if (!transportRequestId) return { continuation, automaticReplay: false,
      conversationWakeConfirmed: false };
    const job = agentcoreBroker?.getForSubject(transportRequestId, owner);
    // getForSubject may have just archived and pruned the full job.
    continuation = broker.nativeContinuation(owner, requestId);
    const archived = continuation?.terminalReceipt;
    const task = (agentcoreBroker && nativeHooks?.reconcileNativeContinuation?.(broker, agentcoreBroker, universalLedger, owner, requestId))
      ?? universalLedger?.findUniqueNativeTaskForApproval(owner, requestId);
    const taskMatches = task?.transportRequestId === transportRequestId;
    return { continuation, transportRequestId,
      ...(taskMatches && task ? { taskProgress: {taskId:task.taskId,stage:task.stage,
        canReportCompletion:task.canReportCompletion} } : {}),
      executionReceipt: job ? { requestId: job.requestId, status: job.status,
        testsPassed: job.result?.testsPassed, completedAt: job.completedAt } : archived,
      receiptSource: job ? "live_job" : archived ? "retained_terminal" : "unavailable",
      automaticReplay: false, conversationWakeConfirmed: false,
      nextAction: taskMatches && task?.canReportCompletion ? "VERIFIED_COMPLETE" :
        taskMatches && task?.stage === "VERIFYING" ? "VERIFY_EXISTING_EXECUTION" : "RECONCILE_EXISTING_EXECUTION" };
  }

  server.registerTool(
    "request_capability",
    {
      title: "Request bounded capability",
      description:
        "Evaluate scoped capability; hard denies remain. Required human approval is separate; no self-approval.",
      inputSchema: {
        profileId: z.string().default("coka-base").describe("coka-base policy; scoped approval."),
        projectId: z.string().min(1).max(128).describe("Project ID bound to capability."),
        providerLabel: z.string().min(1).max(64).optional().describe("Display label only; auth uses client ID."),
        capability: capabilitySchema,
        path: z.string().optional().describe("Exact capability path."),
        commandExecutable: z.string().regex(/^[A-Za-z0-9._+-]+$/).optional().describe("Bare exec; no paths; trusted mapping."),
        commandArgs: z.array(z.string().max(2000)).max(64).optional().describe("Exact argv; changes need approval."),
        networkTarget: z.string().optional().describe("Exact scoped host:port."),
        title: z.string().trim().min(1).max(120).optional().describe("Display: session/task/project title."),
        reason: z.string().max(1000).optional().describe("User-facing purpose, not auth error."),
        task: z.string().optional().describe("Task kind (project.read/write)."),
        workflowId: z.string().regex(/^wf-[A-Za-z0-9_-]{1,90}$/).optional().describe("Stable CPAA workflow ID."),
        planId: z.string().min(1).max(255).optional().describe("Canonical plan basename."),
        planSha256: z.string().regex(/^[a-fA-F0-9]{64}$/).optional().describe("SHA-256 of canonical plan."),
        nativeTaskScope: z.boolean().optional().describe("Attested grant: one root, pinned exec, exact argv; no batch."),
        taskScope: z.object({
          capabilities:z.array(capabilitySchema).min(1).max(16).describe("Task-approved capabilities."),
          paths:z.array(z.string().min(1).max(2048)).min(1).max(1000).describe("Approved task roots or files."),
          commandSpecs:z.array(z.object({executable:z.string().regex(/^[A-Za-z0-9._+-]+$/).describe("Bare executable."),args:z.array(z.string().max(2000)).max(64).describe("Exact argv.")})).max(64).optional().describe("Exact argv; no executable-only task grants."),
          networkTargets:z.array(z.string().max(255)).max(32).optional().describe("Exact network targets."),
          tasks:z.array(z.enum(["project.read","project.write","project.test","project.exec"])).max(4).optional().describe("Approved task kinds."),
        }).optional().describe("Task grant binds profile/workflow/plan."),
        writeTargets: z.array(z.string().min(1).max(1000)).max(1000).optional().describe("Optional approved write targets."),
      },
      annotations: TOOL_ANNOTATIONS.additiveNonIdempotentClosed,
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
        title,
        reason,
        task,
        workflowId,
        planId,
        planSha256,
        writeTargets,
        taskScope,
        nativeTaskScope,
      },
      extra,
    ) =>
      runTool(() => {
        if (commandArgs?.length && !commandExecutable) {
          throw new Error("commandArgs requires commandExecutable");
        }
        let request: CapabilityRequest = {
          capability: capability as Capability,
          subjectId: subjectId(extra),
          providerLabel,
          projectId,
          profileId,
          path,
          command: commandExecutable ? { executable: commandExecutable, args: commandArgs ?? [] } : undefined,
          networkTarget,
          title,
          reason,
          task: resolveEffectiveTask(capability, task),
          workflowId,
          planId,
          planSha256,
          writeTargets,
          taskScope,
        };
        if (nativeTaskScope) {
          if (!agentcoreBroker || !nativeHooks?.bindNativeTaskScope) throw new Error("Native task approval unavailable");
          request = nativeHooks.bindNativeTaskScope(agentcoreBroker, request);
        }
        const advice=principalCapabilityAdvice(request.subjectId,request.capability,request.path);
        if(advice&&!principalApprovalEligible(request))return advice;
        if (!nativeTaskScope && agentcoreBroker && nativeHooks?.ordinaryNativeCapabilityAdvice) {
          const nativeAdvice=nativeHooks.ordinaryNativeCapabilityAdvice(agentcoreBroker,broker,request);
          if(nativeAdvice)return nativeAdvice;
        }
        if(request.task==="workspace.approved-exec-v1"){
          if(!broker.prefersWebPlanApproval(request))return {profileId,decision:"DENY",reason:"ORDINARY_WEB_SCOPE_NOT_REGISTERED",nextAction:"USE_EXISTING_AUTHORIZED_ROUTE"};
          const existing=broker.activeExactApproval(request);
          if(existing)return {...broker.getStatusDetails(existing.requestId)!,profileId,decision:"ALLOW",approvalRequestId:existing.requestId,nextAction:"REUSE_EXISTING_APPROVAL",reason:"Existing exact human approval; check receipt before execution"};
        }
        const profile = principalApprovalProfile(request.subjectId,getPolicyProfile(profileId));
        // The representative argv must never cause a narrower pre-existing grant
        // to stand in for the entire Native batch. Reuse only its exact scope.
        const engine = new CapabilityPolicyEngine(profile, nativeTaskScope ? [] : broker.activeGrants());
        if (taskScope) {
          for (const scopedCapability of taskScope.capabilities) for (const scopedPath of taskScope.paths) {
            const commands = scopedCapability.endsWith(".exec") ? taskScope.commandSpecs ?? [] : [undefined];
            const targets = ["loopback.http","tradingview.cdp"].includes(scopedCapability) ? taskScope.networkTargets ?? [] : [undefined];
            for (const command of commands) for (const networkTarget of targets) {
              if (engine.evaluatePreview({...request,capability:scopedCapability,path:scopedPath,command,networkTarget}).decision === "DENY") throw new Error("Task approval scope exceeds the selected profile");
            }
          }
        }
        const decision = engine.evaluatePreview(request);

        if (decision.decision !== "APPROVAL_REQUIRED") {
          return {
            profileId,
            decision: decision.decision,
            reason: decision.reason,
            grantId: decision.grantId,
            remainingUses: decision.remainingUses,
          };
        }

        if (request.workflowId && (!request.profileId || !request.planId || !request.planSha256 ||
            (!request.path?.trim() && !request.taskScope?.paths.length))) {
          throw new Error("Incomplete CA approval scope: profile, plan fingerprint and explicit path are required");
        }
        if (nativeTaskScope) {
          const active=broker.activeExactApproval(request);
          if(active) {
            return {...broker.getStatusDetails(active.requestId)!,profileId,decision:"ALLOW",
              approvalRequestId:active.requestId,nextAction:"REUSE_EXISTING_APPROVAL",
              reason:"Identical attested Native task scope already approved"};
          }
        }
        if (request.workflowId && broker.activeExactScope(request)) {
          return {
            profileId,
            decision: "ACTIVE_GRANT_SCOPE_MISMATCH",
            nextAction: "INSPECT_EXISTING_APPROVAL_BINDINGS",
          };
        }
        const pending = broker.requestApproval(request);
        const details = broker.getStatusDetails(pending.requestId)!;
        return {
          ...details,
          approvalReview:approvalReview(pending),
          profileId,
          decision: "APPROVAL_REQUIRED",
          reason: decision.reason,
          ...broker.approvalGuidance(approvalUrl(config, pending.requestId, broker.serverInstanceId), pending.request),
        };
      }),
  );

  server.registerTool(
    "approval_status",
    {
      title: "Read capability approval status",
      description: "Read the status of a capability request created by this authenticated MCP client.",
      inputSchema: {
        requestId: z.string().uuid().describe("request_capability ID."),
        expectedServerInstanceId: z.string().uuid().optional().describe("Prior server instance ID."),
        responseDetail: responseDetailSchema,
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, expectedServerInstanceId, responseDetail }, extra) =>
      runTool(() => {
        const authSubject = subjectId(extra);
        const pending = broker.getPending(requestId);
        const isOwned = pending !== undefined && pending.request.subjectId === authSubject;

        if (!isOwned) {
          const evidence=broker.releaseExecutionEvidence(authSubject,requestId);
          if (evidence) return {requestId,status:"unavailable",grantStatus:"missing",remainingUses:0,
            reasonCode:"HISTORICAL_RELEASE_DISPATCH_EVIDENCE",serverInstanceId:broker.serverInstanceId,
            nextStep:"CHECK_EXECUTION_STATUS_FIRST",authority:"none",automaticReplay:false,
            historicalExecutionEvidence:evidence,transportRequestId:evidence.transportRequestId,
            guidance:"이전 승인 원본은 복구되지 않았으나 기존 실행 증거를 보존했습니다. 권한을 재발급하거나 재실행하지 마세요."};
          if (expectedServerInstanceId === undefined) {
            throw new Error("Unknown approval request");
          }
          const serverInstanceChanged = expectedServerInstanceId !== broker.serverInstanceId;
          return {
            status: "unavailable",
            serverInstanceId: broker.serverInstanceId,
            reasonCode: serverInstanceChanged ? "SERVER_INSTANCE_CHANGED" : "REQUEST_UNAVAILABLE",
            nextStep: "CHECK_EXECUTION_STATUS_FIRST",
            guidance: serverInstanceChanged
              ? "서버 인스턴스가 변경되어 요청을 확인할 수 없습니다. 먼저 실행 상태를 확인하세요."
              : "승인 요청을 찾을 수 없습니다. 먼저 실행 상태를 확인하세요.",
          };
        }
        const details = broker.getStatusDetails(requestId)!;
        return compactApprovalReply({
          ...details,
          ...(broker.releaseClaim(authSubject,requestId)?{releaseClaim:broker.releaseClaim(authSubject,requestId)}:{}),
          ...(broker.releaseExecutionEvidence(authSubject,requestId)?{releaseExecutionEvidence:broker.releaseExecutionEvidence(authSubject,requestId)}:{}),
          approvalReview:approvalReview(pending),
          ...(details.status === "pending" && broker.prefersWebPlanApproval(pending.request)
            ? broker.approvalGuidance(approvalUrl(config,requestId,broker.serverInstanceId),pending.request) : {}),
          ...continuationReceipt(authSubject, requestId),
          approvalHistory:broker.approvalHistory(authSubject,requestId)[0],
          ...(pending.request.task==="workspace.approved-exec-v1"
            ?{brokerApprovalEvidence:broker.ordinaryWorkspaceApproval(authSubject,requestId)}
            :{ownerApprovalEvidence:ownerEvidence(pending),ownerApprovalSigningDraft:ownerSigningDraft(pending)}),
          signedWorkspaceExecution:broker.signedWorkspaceExecution(authSubject,requestId),
          ...(expectedServerInstanceId !== undefined
            ? { serverInstanceChanged: expectedServerInstanceId !== broker.serverInstanceId }
            : {}),
        }, responseDetail);
      }),
  );

  server.registerTool(
    "approval_wait",
    {
      title: "Wait for your approval result",
      description:
        "Wait for owned approval (20s); reconnect via approval_events. No repeat confirmation; reconcile execution before retry. Notice is not authority.",
      inputSchema: {
        requestId: z.string().uuid().describe("Owned approval request ID"),
        waitMs: z.number().int().min(0).max(20000).default(15000).describe("Maximum wait in milliseconds"),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, waitMs }, extra) =>
      runTool(async () => {
        const owner = subjectId(extra);
        const result = await broker.waitForApproval(owner, requestId, waitMs, extra.signal);
        const pending = broker.getPending(requestId);
        const review = result.status === "pending" && pending && broker.prefersWebPlanApproval(pending.request)
          ? broker.approvalGuidance(approvalUrl(config,requestId,broker.serverInstanceId),pending.request) : undefined;
        return { ...result, ...(pending?.request.subjectId===owner?{approvalReview:approvalReview(pending)}:{}), ...continuationReceipt(owner, requestId),
          ...(result.status === "pending" ? { nextAction: "WAIT_FOR_EXISTING_APPROVAL",
            guidance: "Keep the original request ID; use approval_wait again while the client is active. On reconnect read approval_events. No new request is needed." } : {}), ...(review ?? {}) };
      }),
  );

  server.registerTool(
    "approval_events",
    {
      title: "Read your durable approval inbox",
      description:
        "Read owned approval decisions/expiry/revocation after reconnect; exact ID filter; no secrets or commands.",
      inputSchema: {
        requestId: z.string().uuid().optional().describe("Filter to an owned request"),
        includeAcknowledged: z.boolean().default(false).describe("Include receipts already acknowledged"),
        limit: z.number().int().min(1).max(100).default(100).describe("Maximum events returned"),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, includeAcknowledged, limit }, extra) =>
      runTool(() => ({
        events: broker.deliveryEvents(subjectId(extra), requestId, includeAcknowledged, limit),
        retentionDays: 7,
        approvalHistory:broker.approvalHistory(subjectId(extra),requestId,limit),
        serverInstanceId: broker.serverInstanceId,
      })),
  );

  server.registerTool(
    "approval_ack",
    {
      title: "Acknowledge your approval notice",
      description:
        "Ack exact event after checkpoint; idempotent, no approval/dispatch/grant use.",
      inputSchema: {
        requestId: z.string().uuid().describe("Owned request ID"),
        eventId: z.string().max(100).describe("Exact event identifier from the inbox"),
      },
      annotations: TOOL_ANNOTATIONS.destructiveIdempotentClosed,
      _meta: authMetadata,
    },
    async ({ requestId, eventId }, extra) =>
      runTool(() => ({
        event: broker.acknowledgeDelivery(subjectId(extra), requestId, eventId),
        dispatchPerformed: false,
      })),
  );

  server.registerTool(
    "approval_resume",
    {
      title: "Reconcile your approved continuation",
      description:
        "Read grant/scope for saved action and server autoResume; never dispatch. Reconcile existing transport via execution_status; no uncertain replay.",
      inputSchema: {
        requestId: z.string().uuid().describe("Owned request ID"),
        scopeDigest: z.string().regex(/^[a-f0-9]{64}$/).describe("approval_status.scopeDigest, NOT actionDigest."),
        previousTransportRequestId: z.string().uuid().optional().describe("Reconcile prior receipt before retry"),
      },
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: authMetadata,
    },
    async ({ requestId, scopeDigest, previousTransportRequestId }, extra) =>
      runTool(() => {
        const owner = subjectId(extra);
        const pending = broker.getPending(requestId);
        if (!pending || pending.request.subjectId !== owner) {
          throw new Error("Unknown approval request");
        }
        if (broker.pendingScopeDigest(pending.request) !== scopeDigest) {
          const knownActionDigest = pending.nativeContinuation?.actionDigest;
          if (knownActionDigest && knownActionDigest === scopeDigest) {
            throw new Error(
              "Digest kind mismatch: the supplied value is the actionDigest, not the scopeDigest. " +
                "The approval scope has not changed; pass the scopeDigest reported by approval_status.",
            );
          }
          throw new Error("Approval scope changed");
        }
        const details = broker.getStatusDetails(requestId)!;
        if(isReceiptWorkspaceTask(pending.request.task)){
          const receipt=broker.signedWorkspaceExecution(owner,requestId);
          const ordinary=pending.request.task==="workspace.approved-exec-v1";
          const evidence=ordinary?broker.ordinaryWorkspaceApproval(owner,requestId):ownerEvidence(pending);
          const command=pending.request.command;
          const ready=!receipt&&!previousTransportRequestId&&details.status==="approved"&&
            details.grantStatus==="active"&&evidence.decision==="VERIFIED_FOR_REVIEW"&&
            command&&pending.request.path;
          return {...details,...(ordinary?{brokerApprovalEvidence:evidence}:{ownerApprovalEvidence:evidence}),signedWorkspaceExecution:receipt,
            readiness:receipt||previousTransportRequestId?"RECONCILE_EXECUTION":ready?"READY_FOR_ORIGINAL_ACTION":"NOT_READY",
            ...(ready?{resubmitVia:{tool:"exec_command",arguments:{
              cmd:JSON.stringify([command.executable,...(command.args??[])]),
              workdir:pending.request.path,login:false,signedApproval:{requestId,scopeDigest}
            }}}:{}),
            autoResume:{state:receipt?"reconcile_existing":ordinary?"explicit_approved_only":"explicit_signed_only"},
            dispatchPerformed:false,automaticReplay:false,conversationWakeConfirmed:false};
        }
        const continuation = broker.nativeContinuation(owner, requestId);
        const autoResume = !continuation
          ? { state: "unavailable" as const }
          : continuation.outcome === "dispatched"
            ? { state: "dispatched" as const, transportRequestId: continuation.transportRequestId }
            : continuation.outcome === "uncertain"
              ? { state: "uncertain" as const }
              : continuation.outcome === "not_dispatched"
                ? { state: "not_dispatched" as const }
                : continuation.claimedAt !== undefined
                  ? { state: "claimed" as const }
                  : details.status === "approved" && details.grantStatus === "active"
                    ? broker.heldActionFor(pending) !== undefined
                      ? { state: "scheduled" as const }
                      : { state: "approved_scope_only" as const }
                    : { state: "awaiting_decision" as const };
        return {
          ...details,
          ...continuationReceipt(owner, requestId),
          autoResume,
          scopeDigest,
          // B2: preserved identifiers of the original action. requestId and
          // scopeDigest already arrive via details; the actionDigest was only
          // exposed when a native continuation had been registered, and no
          // field named the resubmission point. Fill exactly those two gaps;
          // resubmission itself stays with the caller (automaticReplay:false).
          actionDigest: continuation?.actionDigest ?? actionDigest(pending.request),
          resubmitVia: {
            tool: pending.request.capability.startsWith("host.") ? "host_request" : "execution_request",
            approvalRequestId: requestId,
          },
          projectId: pending.request.projectId,
          workflowId: pending.request.workflowId,
          planId: pending.request.planId,
          planSha256: pending.request.planSha256,
          readiness:
            previousTransportRequestId || continuation?.claimedAt !== undefined
              ? "RECONCILE_EXECUTION"
              : details.status === "approved" && details.grantStatus === "active"
                ? "READY_FOR_ORIGINAL_ACTION"
                : "NOT_READY",
          previousTransportRequestId,
          dispatchPerformed: false,
          automaticReplay: false,
        };
      }),
  );

  server.registerTool(
    "revoke_capability",
    {
      title: "Revoke own capability grant",
      description: "Revoke a capability grant owned by this authenticated MCP client. Revocation never grants new access.",
      inputSchema: {
        grantId: z.string().uuid().describe("Owned grant ID to revoke."),
      },
      annotations: TOOL_ANNOTATIONS.destructiveIdempotentClosed,
      _meta: authMetadata,
    },
    async ({ grantId }, extra) =>
      runTool(() => {
        const grant = broker.revokeBySubject(grantId, subjectId(extra));
        return {
          grantId: grant.grantId,
          revokedAt: grant.revokedAt,
        };
      }),
  );
}
