import type { AgentCoreBroker } from "./agentcore-broker.js";
import type { ApprovalBroker, HeldNativeAction, PendingApproval } from "./approval-broker.js";
import type { AppConfig } from "./config.js";
import type { ExecutorRegistry } from "./executor-registry.js";
import { submitNativeForSubject } from "./native-tools.js";
import type { UniversalExecutionLedger, UniversalTaskRecord, ExecutionReceiptRecord } from "./universal-execution-ledger.js";

/** Reconcile only the original, owned, already-dispatched continuation.
 * This function cannot enqueue work, issue a grant, or attest verification.
 * A retained terminal receipt is sufficient for status, never for completion. */
export function reconcileNativeContinuation(
  approvals: ApprovalBroker, broker: AgentCoreBroker,
  ledger: UniversalExecutionLedger | undefined,
  subjectId: string, approvalId: string, expectedTaskId?: string,
): UniversalTaskRecord | undefined {
  if (!ledger) return;
  const task = ledger.findUniqueNativeTaskForApproval(subjectId, approvalId);
  if (!task || (expectedTaskId && task.taskId !== expectedTaskId) ||
      task.savedRequest?.kind !== "native" || task.cancelled ||
      task.stage === "COMPLETED" || task.verificationReceipt) return;
  const pending = approvals.getPending(approvalId);
  if (!pending || pending.request.subjectId !== subjectId ||
      pending.request.projectId !== task.projectId) return;
  // A unique binding is necessary but not enough: the saved Native action
  // must also be the exact action captured by the approval broker.
  const saved = task.savedRequest?.nativeRequest;
  const held = pending.heldNativeAction;
  if (!saved || typeof saved !== "object" || !held || held.projectId !== task.projectId) return;
  const canonical = (value: Record<string, unknown>) => JSON.stringify(
    Object.fromEntries(Object.entries(value).filter(([k,v]) => k !== "approvalRequestId" && v !== undefined).sort(([a],[b]) => a.localeCompare(b))));
  if (canonical(saved as Record<string, unknown>) !== canonical(held.request)) return;
  const continuation = approvals.nativeContinuation(subjectId, approvalId);
  if (continuation?.outcome !== "dispatched" || !continuation.transportRequestId) return;
  const id = continuation.transportRequestId;
  if (task.transportRequestId && task.transportRequestId !== id) return;
  const details = approvals.getStatusDetails(approvalId);
  if (!details || details.status !== "approved" ||
      (task.approvalBinding?.scopeDigest && task.approvalBinding.scopeDigest !== details.scopeDigest)) return;
  const job = broker.getForSubject(id, subjectId);
  if (job && (job.subjectId !== subjectId || job.projectId !== task.projectId ||
      job.backend !== "agentcore.native" || job.nativeRequest?.approvalRequestId !== approvalId)) return;
  const retained = approvals.nativeContinuation(subjectId, approvalId)?.terminalReceipt;
  if (!job && (!retained || retained.requestId !== id)) return;
  const status = job?.status ?? retained!.status;
  const receipt: ExecutionReceiptRecord = {
    transportRequestId: id, status,
    summary: job?.result?.summary,
    testsPassed: job?.result?.testsPassed ?? retained?.testsPassed,
    errorCode: job?.result?.errorCode ?? (status === "expired" ? "EXECUTION_EXPIRED" : undefined),
    uncertainExecution: job ? broker.leaseDiagnostics(job).uncertainExecution : retained!.uncertainExecution,
    recordedAt: job?.completedAt ?? retained?.completedAt ?? job?.leasedAt ?? job?.issuedAt ?? Date.now(),
  };
  if (task.approvalBinding?.status === "approved" && task.executionReceipt?.transportRequestId === id &&
      task.executionReceipt.status === status && task.executionReceipt.testsPassed === receipt.testsPassed &&
      task.executionReceipt.uncertainExecution === receipt.uncertainExecution) return task;
  // Preserve historical approval; this is not a new authority check or grant.
  if (task.approvalBinding?.status !== "approved") ledger.bindApproval(subjectId, task.projectId, task.taskId, {
    ...task.approvalBinding, approvalRequestId: approvalId, status: "approved",
    grantId: details.grantId, scopeDigest: details.scopeDigest,
    boundAt: pending.decidedAt ?? task.approvalBinding?.boundAt ?? Date.now(),
    expiresAt: details.grantExpiresAt,
  });
  return ledger.recordExecutionReceipt(subjectId, task.projectId, task.taskId, receipt);
}

/** Server-side auto-resume for approved Native continuations.
 *
 * When an approval is decided, the broker offers each approved, still
 * unclaimed continuation to this handler. The handler claims the
 * continuation first — the claim is persisted before any dispatch, so a
 * duplicate decision, a duplicate state commit, or a process restart can
 * never produce a second dispatch — then re-enters the exact held action
 * through the same grant-validated dispatch path a live session would
 * use. The outcome is recorded on the continuation:
 *
 * - "dispatched": a transport request ID exists; reconcile it with
 *   execution_status, never by replaying.
 * - "not_dispatched": the dispatch path proved no job was enqueued
 *   (target not ready, native disabled, or a fresh approval demand).
 * - "uncertain": dispatch may have happened but no receipt came back.
 *   Uncertain continuations are never replayed automatically; the
 *   original session can still reconcile and resubmit manually, because
 *   manual resubmission does not consult the claim.
 *
 * Denied, expired, or revoked approvals never reach dispatch: the claim
 * itself re-verifies an approved status and an active grant. */
export function createApprovalResumeHandler(deps: {
  config: AppConfig;
  agentcoreBroker: AgentCoreBroker;
  approvalBroker: ApprovalBroker;
  executorRegistry?: ExecutorRegistry;
  universalLedger?: UniversalExecutionLedger;
}): (item: PendingApproval, action: HeldNativeAction) => Promise<void> {
  const { config, agentcoreBroker, approvalBroker } = deps;
  return async (item, action) => {
    const subjectId = item.request.subjectId;
    const continuation = item.nativeContinuation;
    if (!continuation) return;
    // With no native device active at all, a dispatch attempt could only
    // fail on target readiness. Leave the continuation unclaimed so a
    // later state commit or restart can offer it again once a worker is
    // back; the approval wake notice has already reached the session,
    // which can also resubmit manually in the meantime.
    const binding=item.request.nativeBinding;
    const ready=agentcoreBroker.activeDevices().some(device=>
      device.nativeDirect && device.backends.includes("agentcore.native") &&
      (!binding || (device.deviceId===binding.deviceId &&
        device.releaseVerified===true &&
        device.releaseId===binding.workerReleaseId &&
        device.manifestDigest===binding.workerManifestDigest &&
        device.otpExecutableDigests?.[binding.executable]===binding.executableSha256)) &&
      device.projects.some(project=>project.projectId===action.projectId &&
        (!binding || project.root===binding.projectRoot)));
    if (!ready) return;
    if (!approvalBroker.claimNativeContinuation(subjectId, item.requestId, continuation.actionDigest)) return;
    let outcome: "dispatched" | "not_dispatched" | "uncertain";
    let transportRequestId: string | undefined;
    try {
      const result = (await submitNativeForSubject(
        config,
        agentcoreBroker,
        action.projectId,
        { ...action.request, approvalRequestId: item.requestId },
        subjectId,
        approvalBroker, undefined, undefined, deps.executorRegistry,
      )) as { transportRequestId?: unknown };
      if (typeof result.transportRequestId === "string" && result.transportRequestId) {
        outcome = "dispatched";
        transportRequestId = result.transportRequestId;
      } else {
        outcome = "not_dispatched";
      }
    } catch {
      outcome = "uncertain";
    }
    try {
      approvalBroker.recordNativeContinuation(subjectId, item.requestId, continuation.actionDigest, outcome, transportRequestId);
    } catch {
      console.warn("approval auto-resume outcome could not be recorded; the persisted claim remains authoritative");
    }
    if (outcome === "dispatched") {
      try { reconcileNativeContinuation(approvalBroker, agentcoreBroker, deps.universalLedger, subjectId, item.requestId); }
      catch { console.warn("approval task receipt reconciliation deferred; no replay"); }
      console.log(JSON.stringify({
        event: "approval_auto_resume",
        requestId: item.requestId,
        subjectId,
        projectId: item.request.projectId,
        transportRequestId,
        at: new Date().toISOString(),
      }));
    }
  };
}
