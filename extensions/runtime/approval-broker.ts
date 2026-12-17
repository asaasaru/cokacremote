import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, renameSync, mkdirSync, lstatSync, openSync, closeSync, fsyncSync } from "node:fs";
import path from "node:path";
import {
  classifyAuthorityTier,
  grantScopeDigest,
  grantMatches,
  validNativeExecutionBinding,
} from "./capability-policy.js";
import { actionDigest } from "./capability-ticket.js";
import { isDeepStrictEqual } from "node:util";
import { EventEmitter } from "node:events";
import type { AgentCoreJob } from "./agentcore-types.js";

import type {
  Capability,
  CapabilityGrant,
  CapabilityRequest,
  CommandSpec,
  NativeExecutionBinding,
  ProviderLabel,
} from "./capability-policy.js";

export interface RetainedNativeReceipt {
  requestId: string;
  status: "completed" | "failed" | "blocked" | "cancelled" | "expired";
  completedAt: number;
  testsPassed?: boolean;
  uncertainExecution: boolean;
}

/** Durable evidence for the explicitly opted-in isolated workspace route.
 * A claim is not a successful run. Uncertain claims cannot be replayed. */
export interface SignedWorkspaceExecution {
  approvalId:string;
  actionDigest:string;
  scopeDigest:string;
  claimedAt:number;
  grantUsesAfterClaim:number;
  status:"claimed"|"started"|"completed"|"uncertain";
  sessionId?:string;
  exitCode?:number|null;
  finishedAt?:number;
}

/** Explicit ordinary receipt route; legacy independent-signature route remains separate. */
export function isReceiptWorkspaceTask(task?:string):boolean {
  return task==="workspace.signed-exec-v1"||task==="workspace.approved-exec-v1";
}

export interface ReleaseExecutionEvidence {
  approvalRequestId: string;
  grantId: string;
  subjectId: string;
  projectId: string;
  transportRequestId: string;
  tag: string;
  batch: string;
  fingerprint: string;
  handoffSha256: string;
  action: "prepare"|"deploy";
  status: AgentCoreJob["status"];
  issuedAt: number;
  completedAt?: number;
  testsPassed?: boolean;
}

export interface PendingApproval {
  releaseClaim?: {claimedAt:number; scopeDigest:string; transportRequestId?:string};
  signedWorkspaceExecution?: SignedWorkspaceExecution;
  requestId: string;
  request: CapabilityRequest;
  requestedAt: number;
  expiresAt: number;
  status: "pending" | "approved" | "denied" | "expired";
  grantId?: string;
  decidedAt?: number;
  deliveryEvents?: ApprovalDeliveryEvent[];
  usageAudit?: ApprovalUsageAudit;
  /** Private routing metadata for the operator's own Telegram history.
   * Never exposed in MCP or shared messages. */
  approvalChatId?: string;
  nativeContinuation?: {
    actionDigest: string;
    claimedAt?: number;
    transportRequestId?: string;
    outcome?: "dispatched" | "uncertain" | "not_dispatched";
    terminalReceipt?: RetainedNativeReceipt;
  };
  heldNativeAction?: HeldNativeAction;
}

/** The exact Native action held by an approval, captured at hold time so an
 * approved continuation can be dispatched even after the original session
 * ends. It lives inside the integrity-protected approval state, and the
 * dispatch path revalidates it against the issued grant before anything
 * runs, so a stored payload can never widen the approved scope. */
export interface HeldNativeAction {
  projectId: string;
  request: Record<string, unknown>;
}

export interface ApprovalDeliveryEvent {
  eventId: string;
  requestId: string;
  projectId: string;
  scopeDigest: string;
  workflowId?: string;
  planId?: string;
  planSha256?: string;
  type: "approved" | "denied" | "request_expired" | "grant_expired" | "grant_revoked" | "grant_exhausted";
  occurredAt: number;
  acknowledgedAt?: number;
}

/** Audit observations, not additional authorization. Legacy counts have no
 * recoverable per-use timestamp; a committed counter delta is not a proof of
 * successful execution. OTP-proof consumption is distinct from grant use. */
export interface ApprovalUsageAudit {
  observedFrom: number;
  baselineGrantUses: number;
  baselineProofUses: number | null;
  grantUses: number;
  proofUses: number | null;
  observations: {kind:"grant"|"otp_proof"; observedAt:number; fromUses:number; toUses:number}[];
}

export type ApprovalGrantStatus =
  | "not_issued"
  | "active"
  | "expired"
  | "revoked"
  | "exhausted"
  | "missing";

export type ApprovalReasonCode =
  | "PENDING_OPERATOR_APPROVAL"
  | "APPROVAL_REQUEST_EXPIRED"
  | "APPROVAL_DENIED"
  | "GRANT_ACTIVE"
  | "GRANT_EXPIRED"
  | "GRANT_REVOKED"
  | "GRANT_EXHAUSTED"
  | "GRANT_UNAVAILABLE";

// Stable, display-only contract shared by every owned approval response.
// The button submits a user follow-up; it is never a grant or decision token.
export interface ChatOtpContinuation {
  version: 1;
  kind: "CHECK_EXISTING_OTP";
  label: "OTP 승인 완료";
  requestId: string;
  scopeDigest: string;
  message: string;
  render: "button";
  authority: "none";
  requiresExternalOtp: true;
}

export interface ApprovalStatusDetails {
  chatContinuation?: ChatOtpContinuation;
  requestId: string;
  status: "pending" | "approved" | "denied" | "expired";
  expiresAt: number;
  grantId?: string;
  serverInstanceId: string;
  grantStatus: ApprovalGrantStatus;
  grantExpiresAt?: number;
  remainingUses?: number;
  reasonCode: ApprovalReasonCode;
  scopeDigest: string;
  actionDigest?: string;
  automaticRenewalAllowed?: boolean;
  nextStep: "CHECK_EXECUTION_STATUS_FIRST";
  guidance: string;
}

export interface VerifiedOtpProof {
  proofId: string;
  requestId: string;
  grantId: string;
  verifiedAt: number;
  expiresAt: number;
  channel: "telegram-totp";
  chatId?: string;
  subjectId: string;
  providerLabel?: ProviderLabel;
  projectId: string;
  profileId?: string;
  capabilities: Capability[];
  paths?: string[];
  commands?: string[];
  commandSpecs?: CommandSpec[];
  networkTargets?: string[];
  task?: string;
  workflowId?: string;
  planId?: string;
  planSha256?: string;
  writeTargets?: string[];
  maxUses: number;
  uses: number;
  scopeDigest: string;
  nativeBinding?: NativeExecutionBinding;
}

export interface HumanApprovalInput {
  approvedBy: string;
  approvalChannel: "local-ui" | "operator-cli" | "hardware" | "telegram-totp" | "chat-plan-signal";
  subjectId: string;
  providerLabel?: ProviderLabel;
  projectId: string;
  profileId?: string;
  chatId?: string;
  capabilities: Capability[];
  paths?: string[];
  commands?: string[];
  commandSpecs?: CommandSpec[];
  networkTargets?: string[];
  ttlMs: number;
  maxUses: number;
  task?: string;
  workflowId?: string;
  planId?: string;
  planSha256?: string;
  writeTargets?: string[];
}

const PROVIDER_DISPLAY_NAMES: Record<string, string> = {
  chatgpt: "ChatGPT",
  claude: "Claude",
  codex: "Codex",
  hermes: "Hermes",
};

/** Derive the human-facing display fields of an approval request.
 * Every approval surface (web page, Telegram card, published record)
 * must show who is asking, under what title, and for what purpose;
 * a bare request ID is never an acceptable display. Values already
 * stored on the request win; missing ones are derived from the
 * requester identity and the requested scope itself. */
export function describeApprovalRequest(request: CapabilityRequest): { requesterLabel: string; title: string; summary: string } {
  const requesterLabel = request.requesterLabel
    ?? (request.providerLabel ? (PROVIDER_DISPLAY_NAMES[request.providerLabel] ?? request.providerLabel) : undefined)
    ?? (request.subjectId.startsWith("oauth:") ? "OAuth 연결 에이전트"
      : request.subjectId.startsWith("static:") ? "고정 신원 에이전트"
      : "등록 에이전트");
  const usable = (value: string | undefined) => {
    const text = value?.replace(/[\r\n\t]+/g, " ").trim() ?? "";
    if (/(?:password|token|secret|api[_-]?key|bearer|authorization)\s*[:=]/i.test(text)) return "";
    return /Non-allowlisted executable requires human OTP grant|Native protected file write requires human approval|Managed service mutation requires a fresh scoped human OTP grant|resubmit explicitly with approvalRequestId/i.test(text) ? "" : text;
  };
  const commands = request.taskScope?.commandSpecs ?? (request.command ? [request.command] : []);
  const executables = [...new Set(commands.map(c => c.executable))].slice(0, 4);
  const scopeTitle = [request.projectId, request.planId, executables.join(", ")].filter(Boolean).join(" · ");
  const reason = usable(request.reason);
  const firstLine = reason ? (reason.split(/\r?\n/)[0] ?? "").trim() : "";
  const firstSentence = (firstLine.split(/(?<=[.!?。])\s+/)[0] ?? firstLine).trim();
  const title = usable(request.title)
    || (firstSentence ? (firstSentence.length > 80 ? firstSentence.slice(0, 79) + "…" : firstSentence) : "")
    || `${scopeTitle} · ${request.capability} 승인 요청`;
  let summary = usable(request.summary) || reason || "";
  if (!summary) {
    const scopeBits: string[] = [`${request.projectId}: ${request.capability}`];
    if (commands.length) scopeBits.push(`실행기 ${executables.join(", ")} · 명령 ${commands.length}건`);
    else if (request.path) scopeBits.push(request.path);
    if (request.nativeBinding) scopeBits.push(`장치 ${request.nativeBinding.deviceId}`);
    if (request.planId) scopeBits.push(`Plan ${request.planId}`);
    if (request.task) scopeBits.push(request.task);
    summary = scopeBits.join(" — ");
  }
  return { requesterLabel: usable(requesterLabel).slice(0, 80) || "등록 에이전트", title: title.slice(0, 160), summary: summary.slice(0, 400) };
}

const DELIVERY_RETENTION_MS = 7 * 86400000;
const MAX_APPROVAL_WAITERS = 128;

export class ApprovalBroker {
  readonly serverInstanceId = randomUUID();
  private readonly pending = new Map<string, PendingApproval>();
  private readonly grants = new Map<string, CapabilityGrant>();
  // Signed historical grants from earlier digest versions are retained verbatim
  // for audit only. They are NEVER returned by getGrant/activeGrants or consumed.
  private readonly historicalExpiredGrants = new Map<string, CapabilityGrant>();
  private readonly releaseEvidence = new Map<string, ReleaseExecutionEvidence>();
  private stateFile?: string;
  private stateKey?: string;
  private readonly otpCounters = new Set<number>();
  private readonly otpAttempts = new Map<string, {count:number; expiresAt:number}>();
  private readonly verifiedOtpProofs = new Map<string, VerifiedOtpProof>();
  private readonly deliverySignal = new EventEmitter().setMaxListeners(MAX_APPROVAL_WAITERS);
  private activeWaiters = 0;
  private approvalNoticeHandler?: (subjectId: string, event: ApprovalDeliveryEvent) => Promise<unknown>;
  // A notice is only marked delivered after the handler resolves. A failure
  // schedules a bounded backoff retry instead of being silently lost (the
  // 2026-12-04 17:25:41 wake was lost exactly this way: the send failed and
  // the pre-send attempted mark prevented any retry).
  private readonly approvalNoticesDelivered = new Set<string>();
  private readonly approvalNoticesInFlight = new Set<string>();
  private readonly approvalNoticeRetryState = new Map<string, { attempts: number; nextAt: number }>();
  private approvalNoticeRetryTimer?: NodeJS.Timeout;
  private approvalResumeHandler?: (item: PendingApproval, action: HeldNativeAction) => Promise<void>;
  private readonly approvalResumeInFlight = new Set<string>();
  // Decisions taken before auto-resume was first armed are never resumed:
  // their sessions were already woken and may have resubmitted manually, so
  // dispatching them now could execute an action twice. The arming instant
  // is persisted with the approval state so restarts keep the same line.
  private autoResumeArmedAt?: number;
  private requesterLabelResolver?: (subjectId: string) => string | undefined;

  /** Display only, never an identity or permission grant. */
  setRequesterLabelResolver(resolver: (subjectId: string) => string | undefined): void {
    this.requesterLabelResolver = resolver;
  }

  private static readonly APPROVAL_NOTICE_RETRY_DELAYS_MS = [5_000, 15_000, 45_000, 300_000];

  /** Owner-side wiring only. A wake notice is not an approval or capability. */
  setApprovalNoticeHandler(handler: (subjectId: string, event: ApprovalDeliveryEvent) => Promise<unknown>): void {
    this.approvalNoticeHandler = handler;
    // Recover still-valid, unacknowledged decisions from durable state on
    // service wiring/restart. No periodic polling and no execution replay.
    this.publishCommittedApprovalNotices(Date.now());
  }

  /** Owner-side wiring only. Registering the handler never executes
   * anything by itself: the handler must claim the continuation (a claim
   * is persisted before dispatch) and dispatch through the normal
   * grant-validated path. */
  setApprovalResumeHandler(handler: (item: PendingApproval, action: HeldNativeAction) => Promise<void>): void {
    this.approvalResumeHandler = handler;
    if (this.autoResumeArmedAt === undefined) {
      this.autoResumeArmedAt = Date.now();
      if (this.stateFile) this.persist();
    }
    this.publishApprovalResumes(Date.now());
  }

  /** The held action an approved continuation may dispatch: the payload
   * captured at hold time, or — for approvals created before capture
   * existed — the Native exec fully determined by the capability request
   * itself. Anything else (file writes, generic capability grants) has no
   * payload bound to the approval and stays on the manual resubmission
   * path. */
  heldActionFor(item: PendingApproval): HeldNativeAction | undefined {
    if (item.heldNativeAction) return structuredClone(item.heldNativeAction);
    const request = item.request;
    // A task scope authorizes a set of commands, not a chosen execution order.
    // Its representative command is only a binding anchor, not a held action.
    if (request.taskScope && request.nativeBinding) return undefined;
    if (request.capability === "host.exec" && request.task === "project.exec" && request.command) {
      return {
        projectId: request.projectId,
        request: { op: "exec", executable: request.command.executable, args: [...(request.command.args ?? [])] },
      };
    }
    return undefined;
  }

  /** Readiness is a wake hint only. Existing persisted approval and claim
   * validation remain the sole dispatch authority. */
  reconcileReadyNative(now=Date.now()):void {
    this.publishApprovalResumes(now);
  }

  private publishApprovalResumes(now: number): void {
    const handler = this.approvalResumeHandler;
    if (!handler || this.autoResumeArmedAt === undefined) return;
    for (const item of this.pending.values()) {
      if (item.status !== "approved" || now-item.requestedAt>=DELIVERY_RETENTION_MS) continue;
      if ((item.decidedAt ?? 0) < this.autoResumeArmedAt) continue;
      const continuation = item.nativeContinuation;
      if (!continuation || continuation.claimedAt !== undefined || continuation.outcome !== undefined) continue;
      if (this.approvalResumeInFlight.has(item.requestId)) continue;
      const grant = item.grantId ? this.grants.get(item.grantId) : undefined;
      if (!grant || grant.revokedAt !== undefined || grant.expiresAt <= now || grant.uses >= grant.maxUses) continue;
      const action = this.heldActionFor(item);
      if (!action) continue;
      this.approvalResumeInFlight.add(item.requestId);
      const snapshot = structuredClone(item);
      // The claim inside the handler is the idempotency gate. A handler
      // failure leaves the claim state as the authoritative record; an
      // already-claimed continuation is never offered again, so there is
      // no automatic replay.
      void Promise.resolve().then(() => handler(snapshot, action)).catch(() => {
        console.warn("approval auto-resume dispatch failed; continuation claim state remains authoritative");
      }).finally(() => {
        this.approvalResumeInFlight.delete(item.requestId);
      });
    }
  }

  private publishCommittedApprovalNotices(now: number): void {
    if (!this.stateFile || !this.stateKey || !this.approvalNoticeHandler) return;
    const handler = this.approvalNoticeHandler;
    const retained = new Set<string>();
    for (const item of this.pending.values()) {
      if (now-item.requestedAt>=DELIVERY_RETENTION_MS) continue;
      const event = item.deliveryEvents?.find(e => e.type === "approved");
      if (!event) continue;
      retained.add(event.eventId);
      // Delivery is evidence of a historical decision, not a new grant.
      // A successful held action can exhaust the grant before a lost notice
      // is retried; the original caller must still receive the decision.
      if (event.acknowledgedAt !== undefined ||
          this.approvalNoticesDelivered.has(event.eventId) ||
          this.approvalNoticesInFlight.has(event.eventId)) continue;
      const retry = this.approvalNoticeRetryState.get(event.eventId);
      if (retry && now < retry.nextAt) continue;
      this.approvalNoticesInFlight.add(event.eventId);
      const subject = item.request.subjectId;
      const snapshot = structuredClone(event);
      // Delivery is independent of the human decision and cannot roll it back.
      // Transport receipt deduplication must survive reconnects/restarts.
      void Promise.resolve().then(() => handler(subject, snapshot)).then(() => {
        this.approvalNoticesInFlight.delete(event.eventId);
        this.approvalNoticesDelivered.add(event.eventId);
        this.approvalNoticeRetryState.delete(event.eventId);
      }).catch(() => {
        this.approvalNoticesInFlight.delete(event.eventId);
        const previous = this.approvalNoticeRetryState.get(event.eventId);
        const attempts = (previous?.attempts ?? 0) + 1;
        const delays = ApprovalBroker.APPROVAL_NOTICE_RETRY_DELAYS_MS;
        const delay = delays[Math.min(attempts - 1, delays.length - 1)] ?? 300_000;
        this.approvalNoticeRetryState.set(event.eventId, { attempts, nextAt: Date.now() + delay });
        console.warn("approval wake notice unavailable; authenticated receipt remains authoritative");
        this.scheduleApprovalNoticeRetry(delay);
      });
    }
    for (const id of this.approvalNoticesDelivered) {
      if (!retained.has(id)) this.approvalNoticesDelivered.delete(id);
    }
    for (const id of this.approvalNoticeRetryState.keys()) {
      if (!retained.has(id)) this.approvalNoticeRetryState.delete(id);
    }
  }

  private scheduleApprovalNoticeRetry(delayMs: number): void {
    if (this.approvalNoticeRetryTimer) return;
    this.approvalNoticeRetryTimer = setTimeout(() => {
      this.approvalNoticeRetryTimer = undefined;
      this.publishCommittedApprovalNotices(Date.now());
    }, delayMs);
    this.approvalNoticeRetryTimer.unref?.();
  }

  constructor(
    private readonly pendingTtlMs = 5 * 60 * 60_000,
    private readonly maxGrantTtlMs = 60 * 60_000,
    private readonly maxUsesPerGrant = 100,
  ) {}

  configurePersistence(stateFile: string, integrityKey: string): void {
    if (this.stateFile) return;
    mkdirSync(path.dirname(stateFile), {recursive:true,mode:0o700});
    const directory = lstatSync(path.dirname(stateFile));
    if (!directory.isDirectory() || directory.isSymbolicLink() || (directory.mode & 0o022) !== 0 || (process.getuid && directory.uid !== process.getuid())) throw new Error("Unsafe approval state directory");
    this.stateFile = stateFile;
    this.stateKey = integrityKey;
    if (!existsSync(stateFile)) return;
    const stat = lstatSync(stateFile);
    if (!stat.isFile() || stat.isSymbolicLink() || (stat.mode & 0o077) !== 0 || (process.getuid && stat.uid !== process.getuid())) throw new Error("Unsafe approval state permissions");
    const envelope = JSON.parse(readFileSync(stateFile, "utf8"));
    const mac = createHmac("sha256", integrityKey).update(envelope.payload).digest("hex");
    if (typeof envelope.mac !== "string" || envelope.mac.length !== mac.length || !timingSafeEqual(Buffer.from(mac), Buffer.from(envelope.mac))) throw new Error("Approval state integrity check failed");
    const state = JSON.parse(envelope.payload);
    if (state.version !== 1 || !Array.isArray(state.pending) || !Array.isArray(state.grants) || !Array.isArray(state.proofs) || !Array.isArray(state.counters) || !Array.isArray(state.attempts)) throw new Error("Invalid approval state");
    const loadedAt = Date.now();
    for (const grant of state.grants as CapabilityGrant[]) {
      if (!grant.scopeDigest || !/^[a-f0-9]{64}$/.test(grant.scopeDigest) ||
          !Number.isFinite(grant.expiresAt) || !Number.isSafeInteger(grant.uses) || grant.uses < 0 ||
          !Number.isSafeInteger(grant.maxUses) || grant.maxUses < 1 || grant.uses > grant.maxUses ||
          this.grants.has(grant.grantId) || this.historicalExpiredGrants.has(grant.grantId))
        throw new Error("Invalid persisted approval scope");
      if (grant.scopeDigest !== grantScopeDigest(grant)) {
        if (grant.expiresAt > loadedAt) throw new Error("Invalid persisted active approval scope");
        this.historicalExpiredGrants.set(grant.grantId, grant);
      } else this.grants.set(grant.grantId, grant);
    }
    if (Array.isArray(state.releaseEvidence)) {
      for (const evidence of state.releaseEvidence as ReleaseExecutionEvidence[]) {
        if (!evidence || typeof evidence.approvalRequestId!=="string" || typeof evidence.subjectId!=="string" ||
            !/^[a-f0-9]{64}$/.test(evidence.fingerprint) || this.releaseEvidence.has(evidence.approvalRequestId))
          throw new Error("Invalid release audit evidence");
        this.releaseEvidence.set(evidence.approvalRequestId,evidence);
      }
    }
    for (const pending of state.pending as PendingApproval[]) {
      this.pending.set(pending.requestId, pending);
      // Backfill continuations for pendings created before registration
      // existed, so their consumers can still resume after approval.
      if (pending.status === "pending" && !pending.nativeContinuation) {
        pending.nativeContinuation = { actionDigest: actionDigest(pending.request) };
      }
    }
    for (const proof of state.proofs as VerifiedOtpProof[]) {
      const grant = this.grants.get(proof.grantId);
      if (!grant || proof.scopeDigest !== grant.scopeDigest || proof.subjectId !== grant.subjectId || proof.expiresAt !== grant.expiresAt) throw new Error("Invalid persisted OTP proof");
      this.verifiedOtpProofs.set(proof.proofId, proof);
    }
    for (const counter of state.counters) if (Number.isSafeInteger(counter)) this.otpCounters.add(counter);
    for (const [id, rate] of state.attempts) this.otpAttempts.set(id, rate);
    if (Array.isArray((state as { approvalNoticesDelivered?: unknown }).approvalNoticesDelivered)) {
      for (const id of (state as { approvalNoticesDelivered: unknown[] }).approvalNoticesDelivered) {
        if (typeof id === "string" && id.length <= 200) this.approvalNoticesDelivered.add(id);
      }
    }
    // An arming instant recorded by an earlier run wins over the tentative
    // one set at wiring time, so decisions taken while this process was
    // down stay on the auto-resume side of the line.
    const storedArmedAt = (state as { autoResumeArmedAt?: unknown }).autoResumeArmedAt;
    const hadStoredArmedAt = typeof storedArmedAt === "number" && Number.isFinite(storedArmedAt);
    if (hadStoredArmedAt) this.autoResumeArmedAt = storedArmedAt as number;
    // Snapshot existing counters before proof pruning; mark them as a
    // historical baseline rather than inventing individual old uses.
    this.refreshUsageAudit(Date.now());
    this.pruneExpired();
    // Persistence may be configured after the service handler is wired.
    this.publishCommittedApprovalNotices(Date.now());
    if (this.approvalResumeHandler && !hadStoredArmedAt && this.autoResumeArmedAt !== undefined) {
      // Record the arming instant before offering any resume, so a crash
      // cannot move the line after decisions have been taken.
      this.persist(Date.now());
    }
    this.publishApprovalResumes(Date.now());
  }

  persist(now = Date.now()): void {
    this.refreshUsageAudit(now);
    const changed = this.refreshDeliveryEvents(now);
    if (!this.stateFile || !this.stateKey) {
      if (changed) this.deliverySignal.emit("change");
      this.publishApprovalResumes(now);
      return;
    }
    const payload = JSON.stringify({
      version: 1,
      pending: [...this.pending.values()],
      grants: [...this.grants.values(), ...this.historicalExpiredGrants.values()],
      releaseEvidence: [...this.releaseEvidence.values()],
      proofs: [...this.verifiedOtpProofs.values()],
      counters: [...this.otpCounters],
      attempts: [...this.otpAttempts],
      autoResumeArmedAt: this.autoResumeArmedAt,
      approvalNoticesDelivered: [...this.approvalNoticesDelivered],
    });
    const envelope = JSON.stringify({payload,mac:createHmac("sha256",this.stateKey).update(payload).digest("hex")});
    mkdirSync(path.dirname(this.stateFile), {recursive:true, mode:0o700});
    const temporary = `${this.stateFile}.${randomUUID()}.tmp`;
    writeFileSync(temporary, envelope, {mode:0o600,flag:"wx"});
    const fd = openSync(temporary, "r");
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(temporary, this.stateFile);
    const directory = openSync(path.dirname(this.stateFile), "r");
    try { fsyncSync(directory); } finally { closeSync(directory); }
    // Publish only after the authenticated state has been durably committed.
    if (changed) this.deliverySignal.emit("change");
    this.publishCommittedApprovalNotices(now);
    this.publishApprovalResumes(now);
  }

  historicalExpiredGrantCount(): number { return this.historicalExpiredGrants.size; }

  otpCounterConsumed(counter:number): boolean { return this.otpCounters.has(counter); }
  otpRate(requestId:string): {count:number;expiresAt:number}|undefined { return this.otpAttempts.get(requestId); }
  recordOtpAttempt(requestId:string, rate:{count:number;expiresAt:number}):void { this.otpAttempts.set(requestId,rate); this.persist(); }
  recordOtpCounter(requestId:string,counter:number):void {
    if (this.otpCounters.has(counter)) throw new Error("OTP already consumed");
    this.otpCounters.add(counter);
    for(const value of this.otpCounters) if(value < counter - 3) this.otpCounters.delete(value);
    this.otpAttempts.delete(requestId);
    this.persist();
  }

  pendingScopeDigest(request:CapabilityRequest): string {
    return grantScopeDigest({grantId:"pending",issuedBy:"human",approvalChannel:"telegram-totp",subjectId:request.subjectId,providerLabel:request.providerLabel,projectId:request.projectId,profileId:request.profileId,
      capabilities:request.taskScope?.capabilities ?? [request.capability],paths:request.taskScope?.paths ?? (request.path ? [request.path] : undefined),
      commands:request.taskScope?.commandSpecs?.map(c=>c.executable) ?? (request.command ? [request.command.executable] : undefined),commandSpecs:request.taskScope?.commandSpecs ?? (request.command ? [request.command] : undefined),
      networkTargets:request.taskScope?.networkTargets ?? (request.networkTarget ? [request.networkTarget] : undefined),task:request.task,taskKinds:request.taskScope ? request.taskScope.tasks ?? [] : undefined,
      workflowId:request.workflowId,planId:request.planId,planSha256:request.planSha256,writeTargets:request.writeTargets,nativeBinding:request.nativeBinding,issuedAt:0,expiresAt:0,maxUses:1,uses:0});
  }

  private samePendingScope(left: CapabilityRequest, right: CapabilityRequest): boolean {
    return this.pendingScopeDigest(left) === this.pendingScopeDigest(right) &&
      left.capability === right.capability && left.path === right.path &&
      left.resource === right.resource && left.maxUses === right.maxUses &&
      left.networkTarget === right.networkTarget && Boolean(left.taskScope) === Boolean(right.taskScope) &&
      isDeepStrictEqual(left.command, right.command);
  }

  activeExactScope(request: CapabilityRequest, now = Date.now()): CapabilityGrant | undefined {
    const scope = this.pendingScopeDigest(request);
    return this.activeGrants(now).find(grant => grant.scopeDigest === scope);
  }

  /** Reuse an identical active task scope, including its original approval ID. */
  activeExactApproval(request: CapabilityRequest, now = Date.now()): PendingApproval | undefined {
    const grant=this.activeExactScope(request,now);
    if(!grant)return undefined;
    const item=[...this.pending.values()].find(p=>p.status==="approved" &&
      p.grantId===grant.grantId && this.samePendingScope(p.request,request));
    return item ? structuredClone(item) : undefined;
  }

  private readonly renewalRate = new Map<string,number>();

  listRenewable(now=Date.now()):PendingApproval[]{
    return [...this.pending.values()].filter(item=>{
      if(now-item.requestedAt>7*86400000||item.status==="denied"||item.releaseClaim||this.releaseEvidence.has(item.requestId))return false;
      if(item.status==="expired"||(item.status==="pending"&&item.expiresAt<=now))return true;
      const grant=item.grantId?this.grants.get(item.grantId):undefined;
      return item.status==="approved"&&Boolean(grant&&grant.revokedAt===undefined&&(grant.expiresAt<=now||grant.uses>=grant.maxUses));
    }).map(item=>structuredClone(item));
  }

  renewApproval(requestId:string,scopeDigest:string,validate:(request:CapabilityRequest)=>boolean,now=Date.now()):PendingApproval{
    const original=this.pending.get(requestId);
    if(!original||this.pendingScopeDigest(original.request)!==scopeDigest)throw new Error("scope_changed");
    if(!this.listRenewable(now).some(item=>item.requestId===requestId))throw new Error("not_renewable");
    if(!validate(structuredClone(original.request)))throw new Error("scope_denied");
    if(this.activeGrants(now).some(grant=>grant.scopeDigest===scopeDigest))throw new Error("already_active");
    const existing=this.listPending(now).find(item=>this.samePendingScope(item.request,original.request));
    if(existing)return existing;
    const key=original.request.subjectId;
    if(now-(this.renewalRate.get(key)??0)<5000)throw new Error("renew_rate_limited");
    this.renewalRate.set(key,now);
    return this.requestApproval(original.request,now,original.heldNativeAction);
  }

  listPending(now=Date.now()): PendingApproval[] {
    return [...this.pending.values()].filter(item => item.status === "pending" && item.expiresAt > now).map(item => structuredClone(item));
  }

  finishWorkflow(subjectId:string, workflowId:string, now=Date.now()):void {
    for(const grant of this.grants.values()) if(grant.subjectId === subjectId && grant.workflowId === workflowId) grant.revokedAt=now;
    this.persist();
  }


  private webPlanApprovalEligible?: (request: CapabilityRequest) => boolean;
  setWebPlanApprovalEligibility(check: (request: CapabilityRequest) => boolean): void {
    this.webPlanApprovalEligible = check;
  }
  prefersWebPlanApproval(request: CapabilityRequest): boolean {
    return this.webPlanApprovalEligible?.(request) === true;
  }
  approvalGuidance(fallbackUrl:string, request?: CapabilityRequest): Record<string,string> {
    if (request && this.prefersWebPlanApproval(request)) {
      return {approvalChannel:"web-operator",approvalUrl:fallbackUrl,nextAction:"AWAIT_HUMAN_APPROVAL",
        guidance:"등록된 브라우저에서 승인 링크를 열고 정확한 Plan 명령을 검토하여 승인 또는 거부하세요. 웹에는 인증키·OTP 입력란이 없습니다. 새 브라우저의 최초 연결만 기존 등록된 운영자 경로에서 수행합니다."};
    }
    return this.otpEnabled ? {approvalChannel:"telegram-totp",nextAction:"OPEN_EXISTING_BOT_APPROVAL_LIST",guidance:"기존 vicHermBot의 승인 목록에서 범위를 확인하고 OTP로 답장하세요. 동일 작업 범위는 만료·완료·취소·철회 전까지 재사용됩니다."}
      : {approvalChannel:"web-operator",approvalUrl:fallbackUrl,nextAction:"AWAIT_HUMAN_APPROVAL"};
  }
  otpEnabled = false;

  findActiveMatchingGrant(query: {
    subjectId: string;
    projectId: string;
    capability: Capability;
    path?: string;
    command?: { executable: string; args?: string[] };
    nativeBinding?: NativeExecutionBinding;
    planId?: string;
    planSha256?: string;
    workflowId?: string;
    task?: string;
  }, now = Date.now()): { grant: CapabilityGrant; pending: PendingApproval } | undefined {
    const isPlanOrWorkflowQuery = Boolean(query.planId || query.planSha256 || query.workflowId);
    if (!query.path && !isPlanOrWorkflowQuery && query.task !== "coka.release") return undefined;
    if (query.capability === "host.exec" && !query.command && !isPlanOrWorkflowQuery) return undefined;
    for (const grant of this.grants.values()) {
      if (grant.issuedBy !== "human" || !grant.scopeDigest || grant.scopeDigest !== grantScopeDigest(grant)) continue;
      if (grant.profileId !== "coka-base") continue;
      if (grant.revokedAt !== undefined) continue;
      if (grant.expiresAt <= now) continue;
      if (grant.uses >= grant.maxUses) continue;
      // Preserve strict context isolation: plan/workflow grants only match
      // when the caller supplies the same plan/workflow binding OR the grant
      // was explicitly issued via chat-plan-signal for this project.
      const isChatPlanGrant = grant.approvalChannel === "chat-plan-signal";
      if (isChatPlanGrant && (!query.path || !grant.paths?.length ||
          (query.capability.endsWith(".exec") && (!query.command || !grant.commandSpecs?.length)))) continue;
      if (!isChatPlanGrant) {
        if (grant.workflowId && grant.workflowId !== query.workflowId) continue;
        if (grant.planId && grant.planId !== query.planId) continue;
        if (grant.planSha256 && grant.planSha256.toLowerCase() !== query.planSha256?.toLowerCase()) continue;
        if (grant.writeTargets?.length && !isPlanOrWorkflowQuery) continue;
      } else {
        if (query.planId && grant.planId && grant.planId !== query.planId) continue;
        if (query.planSha256 && grant.planSha256 && grant.planSha256.toLowerCase() !== query.planSha256.toLowerCase()) continue;
      }
      const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "");
      if (grant.subjectId !== query.subjectId || slug(grant.projectId) !== slug(query.projectId)) continue;
      if (grant.projectId.toLowerCase() !== query.projectId.toLowerCase()) continue;
      if ((!isChatPlanGrant || grant.nativeBinding) && JSON.stringify(grant.nativeBinding ?? null) !== JSON.stringify(query.nativeBinding ?? null)) continue;
      if (!grant.capabilities.includes(query.capability)) continue;
      if (!query.path && !isPlanOrWorkflowQuery && query.task !== "coka.release") return undefined;
      if (query.capability === "host.exec" && !query.command && !isPlanOrWorkflowQuery) return undefined;
      if (!isChatPlanGrant && !isPlanOrWorkflowQuery && (!grant.paths?.length || (query.command && !grant.commandSpecs?.length))) continue;
      if (query.path && grant.paths?.length) {
        const matchesPath = grant.paths.some(p => {
          const rel = path.relative(p, query.path!);
          return !rel.startsWith("..") && !path.isAbsolute(rel);
        });
        if (!matchesPath) continue;
      } else if (grant.paths?.length && !query.path && !isPlanOrWorkflowQuery) {
        continue;
      }
      if (query.command && grant.commandSpecs?.length) {
        const matchesCmd = grant.commandSpecs.some(c =>
          c.executable === query.command!.executable &&
          JSON.stringify(c.args ?? []) === JSON.stringify(query.command!.args ?? [])
        );
        if (!matchesCmd) continue;
      } else if (query.command && (isChatPlanGrant || !isPlanOrWorkflowQuery)) {
        continue;
      }
      for (const pending of this.pending.values()) {
        if (pending.grantId === grant.grantId && pending.status === "approved") {
          if (pending.request.profileId !== "coka-base") continue;
          if (!isChatPlanGrant && !isPlanOrWorkflowQuery) {
            if (pending.request.workflowId || pending.request.planId || pending.request.planSha256 || pending.request.writeTargets?.length) continue;
            const expectedTask = query.task ?? (query.capability === "host.exec" ? "project.exec" : query.capability === "host.write" ? "project.write" : undefined);
            if (!expectedTask || pending.request.task !== expectedTask) continue;
          }
          const request: CapabilityRequest = {
            ...pending.request,
            capability: query.capability,
            ...(isChatPlanGrant ? { task: query.task ?? (query.capability.endsWith(".exec") ? "project.exec" : query.capability.endsWith(".write") ? "project.write" : query.capability.endsWith(".read") ? "project.read" : undefined) } : {}),
            path: query.path ?? pending.request.path,
            command: query.command ?? pending.request.command,
            planId: query.planId ?? pending.request.planId,
            planSha256: query.planSha256 ?? pending.request.planSha256,
            workflowId: query.workflowId ?? pending.request.workflowId,
          };
          if (!grantMatches(request, grant, now, "coka-base")) continue;
          return { grant, pending };
        }
      }
    }
    return undefined;
  }

  /**
   * Issue a Tier 2 session grant bound to a canonical Shared Plan approved in chat ("1").
   * Fail-closed: Tier 3 core security/destruction/trading or hard-deny scopes are strictly rejected.
   */
  approveFromChatPlanSignal(
    request: CapabilityRequest,
    now = Date.now(),
  ): { pending: PendingApproval; grant: CapabilityGrant } {
    if (!request.planId || !/^[a-f0-9]{64}$/i.test(request.planSha256 ?? "")) {
      throw new Error("Chat plan approval requires canonical planId and 64-hex planSha256");
    }
    const tier = classifyAuthorityTier(request);
    if (tier === "hard_deny" || tier === "tier3_core_otp") {
      throw new Error(`Scope classified as ${tier} cannot be approved via chat-plan-signal; external human OTP is required`);
    }
    const normalizedReq: CapabilityRequest = {
      ...request,
      profileId: request.profileId ?? "coka-base",
      planSha256: request.planSha256!.toLowerCase(),
    };
    const existing = this.findActiveMatchingGrant(
      {
        subjectId: normalizedReq.subjectId,
        projectId: normalizedReq.projectId,
        capability: normalizedReq.capability,
        path: normalizedReq.path,
        command: normalizedReq.command,
        planId: normalizedReq.planId,
        planSha256: normalizedReq.planSha256,
        workflowId: normalizedReq.workflowId,
        task: normalizedReq.task,
      },
      now,
    );
    if (existing) {
      return existing;
    }
    const pending = this.requestApproval(normalizedReq, now);
    const capabilities = normalizedReq.taskScope?.capabilities ?? [normalizedReq.capability];
    const paths = normalizedReq.taskScope?.paths ?? (normalizedReq.path ? [normalizedReq.path] : undefined);
    const commandSpecs = normalizedReq.taskScope?.commandSpecs ?? (normalizedReq.command ? [normalizedReq.command] : undefined);
    const commands = commandSpecs?.map((c) => c.executable);
    const grant = this.approveFromTrustedChannel(
      pending.requestId,
      {
        approvedBy: "chat-plan-signal-operator",
        approvalChannel: "chat-plan-signal",
        subjectId: normalizedReq.subjectId,
        providerLabel: normalizedReq.providerLabel,
        projectId: normalizedReq.projectId,
        profileId: normalizedReq.profileId,
        capabilities,
        paths,
        commands,
        commandSpecs,
        networkTargets: normalizedReq.taskScope?.networkTargets ?? (normalizedReq.networkTarget ? [normalizedReq.networkTarget] : undefined),
        ttlMs: this.maxGrantTtlMs,
        maxUses: this.maxUsesPerGrant,
        task: normalizedReq.task,
        workflowId: normalizedReq.workflowId,
        planId: normalizedReq.planId,
        planSha256: normalizedReq.planSha256,
        writeTargets: normalizedReq.writeTargets,
      },
      now,
    );
    return { pending: this.getPending(pending.requestId, now)!, grant };
  }

  requestApproval(request: CapabilityRequest, now = Date.now(), heldAction?: HeldNativeAction): PendingApproval {
    if(isReceiptWorkspaceTask(request.task)&&(
      heldAction||request.capability!=="workspace.exec"||request.profileId!=="coka-base"||
      !request.path||!(request.path==="/work/sandbox"||request.path.startsWith("/work/sandbox/"))||
      path.normalize(request.path)!==request.path||!request.command||
      !/^[A-Za-z0-9._+-]+$/.test(request.command.executable)||
      /^(?:sh|bash|zsh|dash|fish|ksh|cmd|powershell|pwsh|sudo|su|doas)(?:\.exe)?$/i.test(request.command.executable)||
      request.taskScope||request.nativeBinding||request.workflowId||request.planId||request.planSha256||
      request.workflowRootScope||request.writeTargets?.length||request.networkTarget||request.resource))
      throw new Error("SIGNED_EXECUTION_SCOPE_MISMATCH");
    if (request.nativeBinding !== undefined && (!validNativeExecutionBinding(request.nativeBinding) || request.capability!=="host.exec" || request.task!=="project.exec" || request.command?.executable!==request.nativeBinding.executable)) throw new Error("invalid Native target binding");
    if (request.taskScope) {
      if (request.workflowId && (!request.profileId || !request.planId || !/^[a-f0-9]{64}$/i.test(request.planSha256 ?? ""))) throw new Error("Task approval requires complete workflow, plan and scope bindings");
      if (!request.taskScope.paths.length || !request.taskScope.capabilities.includes(request.capability)) throw new Error("Task approval requires valid paths and capability bindings");
      if (request.taskScope.capabilities.some(c => c.endsWith(".exec")) && !request.taskScope.commandSpecs?.length) throw new Error("Task execution requires exact approved argv");
      if (request.taskScope.capabilities.some(c => c === "loopback.http" || c === "tradingview.cdp") && !request.taskScope.networkTargets?.length) throw new Error("Task network access requires exact network targets");
      if (request.taskScope.tasks?.length && (!request.task || !request.taskScope.tasks.includes(request.task))) throw new Error("Task scope must include the requested task");
    }
    for (const item of this.pending.values()) {
      if (item.status === "pending" && item.expiresAt > now && this.samePendingScope(item.request, request)) {
        if (heldAction && !item.heldNativeAction) {
          item.heldNativeAction = structuredClone(heldAction);
          this.persist(now);
        }
        return item;
      }
    }
    const requestId = randomUUID();
    const display = describeApprovalRequest({ ...request, requesterLabel: this.requesterLabelResolver?.(request.subjectId) || request.requesterLabel });
    const item: PendingApproval = {
      requestId,
      request: { ...structuredClone(request), title: display.title, summary: display.summary, requesterLabel: display.requesterLabel },
      requestedAt: now,
      expiresAt: now + this.pendingTtlMs,
      status: "pending",
      ...(heldAction ? { heldNativeAction: structuredClone(heldAction) } : {}),
    };
    this.pending.set(requestId, item);
    // Register the exact-action continuation at creation so approval_resume
    // can return it and an authenticated consumer can claim the original
    // action after approval. Before this fix the continuation was defined
    // but never registered anywhere, so resume could not verify the digest.
    this.registerNativeContinuation(item.request.subjectId, requestId, actionDigest(item.request));
    this.persist();
    return item;
  }

  approveFromTrustedChannel(
    requestId: string,
    input: HumanApprovalInput,
    now = Date.now(),
  ): CapabilityGrant {
    const pending = this.pending.get(requestId);
    if (!pending) {
      throw new Error("Unknown approval request");
    }
    if (pending.expiresAt <= now) {
      throw new Error("Approval request expired");
    }
    if (pending.status !== "pending") {
      throw new Error(`Approval request is already ${pending.status}`);
    }
    const slug = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "");
    if (
      input.subjectId !== pending.request.subjectId ||
      slug(input.projectId) !== slug(pending.request.projectId)
    ) {
      throw new Error("Approval subject/project must match the pending request");
    }
    if (
      input.providerLabel !== undefined &&
      pending.request.providerLabel !== undefined &&
      input.providerLabel !== pending.request.providerLabel
    ) {
      throw new Error("Approval provider label must match the pending request");
    }
    if (!input.capabilities.includes(pending.request.capability)) {
      throw new Error("Approval must include the requested capability");
    }
    for (const key of ["profileId", "task", "workflowId", "planId", "planSha256", "writeTargets"] as const) {
      if (pending.request[key] !== undefined && input[key] !== undefined && !isDeepStrictEqual(input[key], pending.request[key])) throw new Error("Approval scope differs from pending request");
    }
    if (!input.approvedBy.trim()) {
      throw new Error("approvedBy is required");
    }

    const ttlMs = Math.min(Math.max(1, input.ttlMs), this.maxGrantTtlMs);
    const maxUses = (isReceiptWorkspaceTask(pending.request.task) || pending.request.task==="coka.release") ? 1 : Math.min(Math.max(1, input.maxUses), this.maxUsesPerGrant);
    const profileId = input.profileId ?? pending.request.profileId;
    const task = input.task ?? pending.request.task;
    const workflowId = input.workflowId ?? pending.request.workflowId;
    const planId = input.planId ?? pending.request.planId;
    const planSha256 = input.planSha256 ?? pending.request.planSha256;
    const writeTargets = input.writeTargets ?? pending.request.writeTargets;

    const grant: CapabilityGrant = {
      grantId: randomUUID(),
      issuedBy: "human",
      approvalChannel: input.approvalChannel,
      subjectId: input.subjectId,
      providerLabel: input.providerLabel,
      projectId: input.projectId,
      profileId,
      capabilities: [...new Set(input.capabilities)],
      paths: input.paths ? [...new Set(input.paths)] : undefined,
      commands: input.commands ? [...new Set(input.commands)] : undefined,
      commandSpecs: input.commandSpecs
        ? input.commandSpecs.map((spec) => ({
            executable: spec.executable,
            args: spec.args ? [...spec.args] : [],
          }))
        : undefined,
      networkTargets: input.networkTargets ? [...new Set(input.networkTargets)] : undefined,
      issuedAt: now,
      expiresAt: now + ttlMs,
      maxUses,
      uses: 0,
      task,
      taskKinds: pending.request.taskScope ? pending.request.taskScope.tasks ?? [] : undefined,
      workflowId,
      planId,
      planSha256,
      writeTargets,
      nativeBinding: pending.request.nativeBinding ? {...pending.request.nativeBinding} : undefined,
    };

    grant.scopeDigest = grantScopeDigest(grant);
    if(isReceiptWorkspaceTask(pending.request.task)&&
      grant.scopeDigest!==this.pendingScopeDigest(pending.request))
      throw new Error("SIGNED_EXECUTION_GRANT_SCOPE_MISMATCH");

    if (input.approvalChannel === "telegram-totp") {
      const proof: VerifiedOtpProof = {
        proofId: randomUUID(),
        requestId,
        grantId: grant.grantId,
        verifiedAt: now,
        expiresAt: grant.expiresAt,
        channel: "telegram-totp",
        chatId: input.chatId,
        subjectId: grant.subjectId,
        providerLabel: grant.providerLabel,
        projectId: grant.projectId,
        profileId: grant.profileId,
        capabilities: grant.capabilities,
        paths: grant.paths,
        commands: grant.commands,
        commandSpecs: grant.commandSpecs,
        networkTargets: grant.networkTargets,
        task: grant.task,
        workflowId: grant.workflowId,
        planId: grant.planId,
        planSha256: grant.planSha256,
        writeTargets: grant.writeTargets,
        maxUses: grant.maxUses,
        uses: 0,
        scopeDigest: grant.scopeDigest,
        nativeBinding: grant.nativeBinding ? {...grant.nativeBinding} : undefined,
      };
      this.verifiedOtpProofs.set(proof.proofId, proof);
    }

    pending.status = "approved";
    pending.decidedAt = now;
    pending.grantId = grant.grantId;
    if(input.approvalChannel==="telegram-totp" && input.chatId)
      pending.approvalChatId=input.chatId;
    pending.usageAudit={observedFrom:now,baselineGrantUses:0,baselineProofUses:input.approvalChannel==="telegram-totp"?0:null,
      grantUses:0,proofUses:input.approvalChannel==="telegram-totp"?0:null,observations:[]};
    this.grants.set(grant.grantId, grant);
    this.persist(now);
    return grant;
  }

  denyFromTrustedChannel(requestId: string, now = Date.now()): PendingApproval {
    const pending = this.pending.get(requestId);
    if (!pending) {
      throw new Error("Unknown approval request");
    }
    if (pending.status !== "pending") {
      throw new Error(`Approval request is already ${pending.status}`);
    }
    pending.status = "denied";
    pending.decidedAt = now;
    this.persist(now);
    return pending;
  }

  revokeFromTrustedChannel(grantId: string, now = Date.now()): CapabilityGrant {
    const grant = this.grants.get(grantId);
    if (!grant) {
      throw new Error("Unknown grant");
    }
    grant.revokedAt = now;
    this.persist();
    return grant;
  }

  revokeBySubject(grantId: string, subjectId: string, now = Date.now()): CapabilityGrant {
    const grant = this.grants.get(grantId);
    if (!grant || grant.subjectId !== subjectId) {
      throw new Error("Unknown grant");
    }
    grant.revokedAt = now;
    this.persist();
    return grant;
  }

  activeGrants(now = Date.now()): CapabilityGrant[] {
    return [...this.grants.values()].filter(
      (grant) => grant.revokedAt === undefined && grant.expiresAt > now && grant.uses < grant.maxUses,
    );
  }

  activeGrantsForSubject(subjectId: string, now = Date.now()): CapabilityGrant[] {
    return this.activeGrants(now).filter((grant) => grant.subjectId === subjectId);
  }

  getPending(requestId: string, now = Date.now()): PendingApproval | undefined {
    const item = this.pending.get(requestId);
    if (!item) {
      return undefined;
    }
    if (item.status === "pending" && now >= item.expiresAt) {
      return {
        ...item,
        status: "expired",
      };
    }
    return item;
  }

  getStatusDetails(requestId: string, now = Date.now()): ApprovalStatusDetails | undefined {
    const pending = this.pending.get(requestId);
    if (!pending) {
      return undefined;
    }
    const effectiveStatus =
      pending.status === "pending" && now >= pending.expiresAt
        ? "expired"
        : pending.status;

    let grantStatus: ApprovalGrantStatus;
    let grant: CapabilityGrant | undefined;

    if (!pending.grantId) {
      grantStatus = "not_issued";
    } else {
      grant = this.grants.get(pending.grantId);
      const archived = this.historicalExpiredGrants.get(pending.grantId);
      if (archived) {
        grant = archived;
        grantStatus = archived.revokedAt !== undefined ? "revoked" : "expired";
      } else if (!grant) {
        grantStatus = "missing";
      } else if (grant.revokedAt !== undefined) {
        grantStatus = "revoked";
      } else if (now >= grant.expiresAt) {
        grantStatus = "expired";
      } else if (grant.uses >= grant.maxUses) {
        grantStatus = "exhausted";
      } else {
        grantStatus = "active";
      }
    }

    let reasonCode: ApprovalReasonCode;
    let guidance: string;

    if (effectiveStatus === "pending") {
      reasonCode = "PENDING_OPERATOR_APPROVAL";
      guidance = "운영자의 승인을 대기 중입니다. 먼저 실행 상태를 확인하세요.";
    } else if (effectiveStatus === "expired") {
      reasonCode = "APPROVAL_REQUEST_EXPIRED";
      guidance = "승인 요청 시간이 만료되었습니다. 자동 재승인 요청을 생성하지 말고, 먼저 실행 상태를 확인한 뒤 필요한 경우에만 기존 요청 갱신(renew)을 사용하세요.";
    } else if (effectiveStatus === "denied") {
      reasonCode = "APPROVAL_DENIED";
      guidance = "운영자가 승인 요청을 거부했습니다. 먼저 실행 상태를 확인하세요.";
    } else {
      switch (grantStatus) {
        case "active":
          reasonCode = "GRANT_ACTIVE";
          guidance = "승인 권한이 유효합니다. 먼저 실행 상태를 확인한 후 작업을 진행하세요.";
          break;
        case "revoked":
          reasonCode = "GRANT_REVOKED";
          guidance = "승인 권한이 취소(철회)되었습니다. 먼저 실행 상태를 확인하세요.";
          break;
        case "expired":
          reasonCode = "GRANT_EXPIRED";
          guidance = "승인 권한 유효시간이 만료되었습니다. 먼저 실행 상태를 확인한 후 필요 시 재요청하세요.";
          break;
        case "exhausted":
          reasonCode = "GRANT_EXHAUSTED";
          guidance = "승인 권한의 최대 사용 횟수를 모두 소진했습니다. 먼저 실행 상태를 확인한 후 필요 시 재요청하세요.";
          break;
        default:
          reasonCode = "GRANT_UNAVAILABLE";
          guidance = "승인 권한을 사용할 수 없습니다. 먼저 실행 상태를 확인하세요.";
          break;
      }
    }

    const scopeDigest = this.pendingScopeDigest(pending.request);
    // OTP confirmation and direct human authorization are independent. Keep
    // this action available even when inlineDecisionAvailable is false.
    const chatContinuation: ChatOtpContinuation | undefined =
      effectiveStatus === "pending" && this.otpEnabled && !this.prefersWebPlanApproval(pending.request)
        ? {version: 1, kind: "CHECK_EXISTING_OTP", label: "OTP 승인 완료",
           requestId: pending.requestId, scopeDigest, render: "button", authority: "none",
           requiresExternalOtp: true,
           message: `OTP 승인 완료. 기존 요청 ${pending.requestId} (scopeDigest ${scopeDigest})의 실제 승인 상태와 실행 영수증을 확인하고 동일 작업을 계속해. 새 승인 요청이나 중복 실행은 하지 마.`}
        : undefined;
    return {
      ...(chatContinuation ? { chatContinuation } : {}),
      requestId: pending.requestId,
      status: effectiveStatus,
      expiresAt: pending.expiresAt,
      grantId: pending.grantId,
      serverInstanceId: this.serverInstanceId,
      scopeDigest,
      ...(pending.nativeContinuation ? { actionDigest: pending.nativeContinuation.actionDigest } : {}),
      grantStatus,
      ...(grant
        ? {
            grantExpiresAt: grant.expiresAt,
            remainingUses: grantStatus === "active" ? Math.max(0, grant.maxUses - grant.uses) : 0,
          }
        : {}),
      reasonCode,
      ...(effectiveStatus === "expired" || grantStatus === "expired" ? { automaticRenewalAllowed: false } : {}),
      nextStep: "CHECK_EXECUTION_STATUS_FIRST",
      guidance,
    };
  }

  /** A compact, owner-scoped outbox in the same authenticated state as grants.
   * Events are notices, never permission or proof that an operation ran. */
  private refreshDeliveryEvents(now: number): boolean {
    let changed = false;
    for (const item of this.pending.values()) {
      // Delivery eligibility is bounded, but already recorded ACK and
      // continuation evidence remains available for owned historical reads.
      // Never recreate missing historical events after the active window.
      if (now - item.requestedAt >= DELIVERY_RETENTION_MS) continue;
      const append = (type: ApprovalDeliveryEvent["type"], occurredAt: number): void => {
        const eventId = item.requestId + ":" + type;
        if (item.deliveryEvents?.some((event) => event.eventId === eventId)) return;
        const request = item.request;
        (item.deliveryEvents ??= []).push({
          eventId,
          requestId: item.requestId,
          projectId: request.projectId,
          scopeDigest: this.pendingScopeDigest(request),
          workflowId: request.workflowId,
          planId: request.planId,
          planSha256: request.planSha256,
          type,
          occurredAt,
        });
        changed = true;
      };
      if (item.status === "denied") {
        append("denied", item.decidedAt ?? item.requestedAt);
      } else if (item.status === "expired" || (item.status === "pending" && now >= item.expiresAt)) {
        append("request_expired", item.expiresAt);
      } else if (item.status === "approved") {
        const grant = item.grantId ? this.grants.get(item.grantId) : undefined;
        append("approved", item.decidedAt ?? grant?.issuedAt ?? item.requestedAt);
        if (grant) {
          if (grant.revokedAt !== undefined) append("grant_revoked", grant.revokedAt);
          if (grant.expiresAt <= now) append("grant_expired", grant.expiresAt);
          if (grant.uses >= grant.maxUses) append("grant_exhausted", now);
        }
      }
    }
    return changed;
  }

  signedWorkspaceExecution(subjectId:string,requestId:string):SignedWorkspaceExecution|undefined {
    const item=this.ownedApproval(subjectId,requestId);
    return item.signedWorkspaceExecution && structuredClone(item.signedWorkspaceExecution);
  }

  // Caller has already checked the independent owner signature and the current
  // registered isolated executor. Keep claim and consumption synchronous and
  // durable before dispatch. Legacy generic approvals cannot opt in retroactively.
  /** Read-only server-origin evidence; never trusts a caller or Buzz assertion. */
  ordinaryWorkspaceApproval(subjectId:string,requestId:string,now=Date.now()) {
    const item=this.ownedApproval(subjectId,requestId);
    const req=item.request;
    const status=this.getStatusDetails(requestId,now);
    const grant=item.grantId?this.grants.get(item.grantId):undefined;
    if(req.task!=="workspace.approved-exec-v1"||!this.stateFile||!this.stateKey||
       !this.prefersWebPlanApproval(req)||classifyAuthorityTier(req)!=="tier1_auto"||
       status?.status!=="approved"||status.grantStatus!=="active"||
       !grant||grant.issuedBy!=="human"||grant.maxUses!==1||grant.uses!==0||
       grant.scopeDigest!==this.pendingScopeDigest(req)||!grantMatches(req,grant,now,req.profileId))
      return {decision:"DENY" as const,reason:"ORDINARY_APPROVAL_NOT_ACTIVE",authority:"none" as const};
    const proof=grant.approvalChannel==="telegram-totp"?
      [...this.verifiedOtpProofs.values()].find(p=>p.requestId===requestId&&p.grantId===grant.grantId&&
        p.channel==="telegram-totp"&&p.scopeDigest===grant.scopeDigest&&p.subjectId===subjectId&&
        p.projectId===req.projectId&&p.expiresAt===grant.expiresAt&&p.verifiedAt===grant.issuedAt&&
        p.uses===0&&p.maxUses===1&&p.expiresAt>now):undefined;
    if(grant.approvalChannel!=="local-ui"&&!proof)
      return {decision:"DENY" as const,reason:"ORDINARY_APPROVAL_CHANNEL_UNVERIFIED",authority:"none" as const};
    return {decision:"VERIFIED_FOR_REVIEW" as const,reason:"BROKER_HUMAN_APPROVAL_VERIFIED",
      authority:"none" as const,channel:grant.approvalChannel};
  }

  claimSignedWorkspaceExecution(subjectId:string,requestId:string,scopeDigest:string,
      cwd:string,command:CommandSpec, now=Date.now()):SignedWorkspaceExecution {
    const item=this.ownedApproval(subjectId,requestId);
    const req=item.request;
    if(item.signedWorkspaceExecution)throw new Error("SIGNED_EXECUTION_ALREADY_CLAIMED");
    if(!this.stateFile||!this.stateKey)throw new Error("SIGNED_EXECUTION_PERSISTENCE_REQUIRED");
    if(req.capability!=="workspace.exec"||req.profileId!=="coka-base"||
       !isReceiptWorkspaceTask(req.task)||req.taskScope||req.nativeBinding||
       req.workflowId||req.planId||req.planSha256||req.workflowRootScope||
       req.writeTargets?.length||req.networkTarget||req.resource||
       req.path!==cwd||!req.command||req.command.executable!==command.executable||
       !isDeepStrictEqual(req.command.args??[],command.args??[])||
       this.pendingScopeDigest(req)!==scopeDigest)
      throw new Error("SIGNED_EXECUTION_SCOPE_MISMATCH");
    const status=this.getStatusDetails(requestId,now);
    const grant=item.grantId?this.grants.get(item.grantId):undefined;
    if(status?.status!=="approved"||status.grantStatus!=="active"||
       !grant||grant.uses!==0||grant.maxUses!==1||grant.scopeDigest!==scopeDigest||!grantMatches(req,grant,now,req.profileId))
      throw new Error("SIGNED_EXECUTION_GRANT_UNAVAILABLE");
    // An unsuccessful/uncertain persistence attempt is never a reason to retry
    // in this process; no command is dispatched until persist returns.
    if(req.task==="workspace.approved-exec-v1"){
      const evidence=this.ordinaryWorkspaceApproval(subjectId,requestId,now);
      if(evidence.decision!=="VERIFIED_FOR_REVIEW")throw new Error("ORDINARY_APPROVAL_EVIDENCE_DENIED");
      if(grant.approvalChannel==="telegram-totp"){
        const proof=[...this.verifiedOtpProofs.values()].find(p=>p.requestId===requestId&&p.grantId===grant.grantId)!;
        proof.uses+=1;
      }
    }
    grant.uses+=1;
    const claim:SignedWorkspaceExecution={approvalId:requestId,scopeDigest,
      actionDigest:actionDigest(req),claimedAt:now,grantUsesAfterClaim:grant.uses,status:"claimed"};
    item.signedWorkspaceExecution=claim;
    this.persist(now);
    return structuredClone(claim);
  }

  recordSignedWorkspaceExecution(subjectId:string,requestId:string,
      update:{status:"started"|"completed"|"uncertain";sessionId?:string;exitCode?:number|null}):SignedWorkspaceExecution {
    const item=this.ownedApproval(subjectId,requestId);
    const receipt=item.signedWorkspaceExecution;
    if(!receipt||receipt.status==="completed"||receipt.status==="uncertain"||
       (update.status==="started"&&receipt.status!=="claimed")||
       (update.status==="completed"&&receipt.status!=="started")||
       (update.status!=="uncertain"&&!update.sessionId)||
       (receipt.sessionId&&update.sessionId&&receipt.sessionId!==update.sessionId))
      throw new Error("INVALID_SIGNED_EXECUTION_TRANSITION");
    receipt.status=update.status;
    if(update.sessionId)receipt.sessionId=update.sessionId;
    if(update.status==="completed"){
      receipt.exitCode=update.exitCode??null;
      receipt.finishedAt=Date.now();
    }
    this.persist();
    return structuredClone(receipt);
  }

  /** Exact, persistent one-use claim. No dispatch occurs unless the durable
   * claim succeeds. A failed/uncertain dispatch is never automatically replayed. */
  claimCokaReleaseGrant(subjectId:string, requestId:string, request:CapabilityRequest, now=Date.now()):CapabilityGrant {
    if (!this.stateFile || !this.stateKey) throw new Error("RELEASE_APPROVAL_PERSISTENCE_REQUIRED");
    const item=this.ownedApproval(subjectId,requestId);
    const grant=item.grantId?this.grants.get(item.grantId):undefined;
    if (request.task!=="coka.release" || item.request.task!=="coka.release" ||
        !this.samePendingScope(item.request,request) || item.releaseClaim ||
        item.status!=="approved" || !grant || grant.maxUses!==1 || grant.uses!==0 ||
        grant.approvalChannel!=="telegram-totp" ||
        grant.scopeDigest!==this.pendingScopeDigest(request) ||
        !grantMatches(request,grant,now,request.profileId))
      throw new Error("RELEASE_APPROVAL_SCOPE_OR_USE_MISMATCH");
    const proof=[...this.verifiedOtpProofs.values()].find(p=>p.requestId===requestId &&
      p.grantId===grant.grantId && p.scopeDigest===grant.scopeDigest &&
      p.subjectId===subjectId && p.uses===0 && p.maxUses===1 && p.expiresAt>now);
    if (!proof) throw new Error("RELEASE_OTP_PROOF_UNAVAILABLE");
    grant.uses=1; proof.uses=1;
    item.releaseClaim={claimedAt:now,scopeDigest:grant.scopeDigest};
    this.persist(now);
    return structuredClone(grant);
  }

  /** Archive actual broker dispatch/terminal evidence. Never create a pending
   * approval, grant, OTP proof, or continuation from historical evidence. */
  retainReleaseExecutionEvidence(job:AgentCoreJob):void {
    const a=job.cokaReleaseApproval;
    if (!a || job.task!=="coka.release" || job.projectId!=="connector" ||
        job.subjectId!==a.subjectId || job.planId!==a.tag || job.planSha256!==a.fingerprint ||
        job.backend!=="agentcore.antigravity") return;
    const evidence:ReleaseExecutionEvidence={approvalRequestId:a.approvalRequestId,grantId:a.grantId,
      subjectId:a.subjectId,projectId:job.projectId,transportRequestId:job.requestId,
      tag:a.tag,batch:a.batch,fingerprint:a.fingerprint,handoffSha256:a.handoffSha256,
      action:a.action,status:job.status,issuedAt:job.issuedAt,
      ...(job.completedAt!==undefined?{completedAt:job.completedAt}:{}),
      ...(job.result?.testsPassed!==undefined?{testsPassed:job.result.testsPassed}:{})};
    const prior=this.releaseEvidence.get(a.approvalRequestId);
    if (prior && (prior.transportRequestId!==job.requestId || prior.subjectId!==a.subjectId ||
      prior.grantId!==a.grantId || prior.fingerprint!==a.fingerprint || prior.batch!==a.batch ||
      prior.handoffSha256!==a.handoffSha256 || prior.action!==a.action))
      throw new Error("RELEASE_AUDIT_CONFLICT");
    if (isDeepStrictEqual(prior,evidence)) return;
    const item=this.pending.get(a.approvalRequestId);
    const previousClaim=item?.releaseClaim?structuredClone(item.releaseClaim):undefined;
    if (item?.releaseClaim && item.request.subjectId===a.subjectId && item.grantId===a.grantId)
      item.releaseClaim.transportRequestId=job.requestId;
    const legacyGrant=this.grants.get(a.grantId);
    const previousRevokedAt=legacyGrant?.revokedAt;
    // Older servers issued session-sized release grants without consuming them.
    // Revoke only the exact already-dispatched release grant; never invent use counts.
    if (legacyGrant && legacyGrant.maxUses!==1 && legacyGrant.revokedAt===undefined &&
      item?.grantId===a.grantId && item.request.subjectId===a.subjectId &&
      item.request.task==="coka.release" && item.request.planId===a.tag &&
      item.request.planSha256===a.fingerprint && item.request.command?.executable==="coka_deployment_hub.py" &&
      isDeepStrictEqual(item.request.command.args,[a.action==="deploy"?"cpaa-deploy":"cpaa-prepare",a.batch,a.handoffSha256]))
      legacyGrant.revokedAt=Date.now();
    this.releaseEvidence.set(a.approvalRequestId,evidence);
    try { this.persist(); }
    catch(error) {
      if(prior)this.releaseEvidence.set(a.approvalRequestId,prior);
      else this.releaseEvidence.delete(a.approvalRequestId);
      if(item&&previousClaim)item.releaseClaim=previousClaim;
      if(legacyGrant) {
        if(previousRevokedAt===undefined)delete legacyGrant.revokedAt;
        else legacyGrant.revokedAt=previousRevokedAt;
      }
      throw error;
    }
  }

  releaseExecutionEvidence(subjectId:string,requestId:string):Omit<ReleaseExecutionEvidence,"subjectId">|undefined {
    const evidence=this.releaseEvidence.get(requestId);
    if (!evidence || evidence.subjectId!==subjectId) return undefined;
    const {subjectId:_owner,...display}=evidence;
    return structuredClone(display);
  }

  /** Read-only fallback for a pruned transport receipt; never grants execution authority. */
  releaseEvidenceForTransport(subjectId:string,requestId:string) {
    const matches=[...this.releaseEvidence.values()].filter(e=>e.subjectId===subjectId && e.transportRequestId===requestId);
    const [match]=matches;
    return matches.length===1 && match?this.releaseExecutionEvidence(subjectId,match.approvalRequestId):undefined;
  }

  releaseEvidenceForScope(subjectId:string,tag:string,fingerprint:string,batch:string,handoff:string,action:"prepare"|"deploy") {
    const evidence=[...this.releaseEvidence.values()].find(e=>e.subjectId===subjectId &&
      e.tag===tag && e.fingerprint===fingerprint && e.batch===batch &&
      e.handoffSha256===handoff && e.action===action);
    return evidence?this.releaseExecutionEvidence(subjectId,evidence.approvalRequestId):undefined;
  }

  releaseClaim(subjectId:string,requestId:string):PendingApproval["releaseClaim"] {
    const item=this.pending.get(requestId);
    return item?.request.subjectId===subjectId && item.releaseClaim ? structuredClone(item.releaseClaim):undefined;
  }

  private ownedApproval(subjectId: string, requestId: string): PendingApproval {
    const item = this.pending.get(requestId);
    if (!item || item.request.subjectId !== subjectId) throw new Error("Unknown approval request");
    return item;
  }

  deliveryEvents(subjectId: string, requestId?: string, includeAcknowledged = false, limit = 100, now = Date.now()): ApprovalDeliveryEvent[] {
    if (requestId) this.ownedApproval(subjectId, requestId);
    // Time-based expiry needs no new background worker. Reconcile on reads.
    this.persistDeliveryChanges(now);
    return [...this.pending.values()]
      .filter((item) => item.request.subjectId === subjectId && (!requestId || item.requestId === requestId) && now-item.requestedAt<DELIVERY_RETENTION_MS)
      .flatMap((item) => item.deliveryEvents ?? [])
      .filter((event) => includeAcknowledged || event.acknowledgedAt === undefined)
      .sort((a, b) => a.occurredAt - b.occurredAt || a.eventId.localeCompare(b.eventId))
      .slice(0, Math.min(100, Math.max(1, limit)))
      .map((event) => structuredClone(event));
  }

  registerNativeContinuation(subjectId: string, requestId: string, actionDigest: string): boolean {
    const item = this.ownedApproval(subjectId, requestId);
    if (!/^[a-f0-9]{64}$/.test(actionDigest)) throw new Error("Invalid continuation fingerprint");
    if (item.nativeContinuation) return item.nativeContinuation.actionDigest === actionDigest;
    if (this.getStatusDetails(requestId)?.status !== "pending") return false;
    item.nativeContinuation = { actionDigest };
    try {
      this.persist();
    } catch (error) {
      delete item.nativeContinuation;
      throw error;
    }
    return true;
  }

  nativeContinuation(subjectId: string, requestId: string): PendingApproval["nativeContinuation"] {
    const binding = this.ownedApproval(subjectId, requestId).nativeContinuation;
    return binding ? structuredClone(binding) : undefined;
  }

  claimNativeContinuation(subjectId: string, requestId: string, actionDigest: string): boolean {
    const binding = this.ownedApproval(subjectId, requestId).nativeContinuation;
    if (!binding || binding.actionDigest !== actionDigest || binding.claimedAt !== undefined ||
        Date.now()-this.ownedApproval(subjectId,requestId).requestedAt>=DELIVERY_RETENTION_MS) return false;
    const status = this.getStatusDetails(requestId);
    if (status?.status !== "approved" || status.grantStatus !== "active") return false;
    // Commit the claim before dispatch. An interruption between claim and receipt
    // is uncertain and must never be automatically replayed.
    binding.claimedAt = Date.now();
    try {
      this.persist();
    } catch (error) {
      delete binding.claimedAt;
      throw error;
    }
    return true;
  }

  recordNativeContinuation(subjectId: string, requestId: string, actionDigest: string, outcome: "dispatched" | "uncertain" | "not_dispatched", transportRequestId?: string): void {
    const binding = this.ownedApproval(subjectId, requestId).nativeContinuation;
    if (!binding || binding.actionDigest !== actionDigest || binding.claimedAt === undefined || binding.outcome) throw new Error("Invalid continuation claim");
    if (outcome === "dispatched" && !transportRequestId) throw new Error("Missing dispatch receipt");
    binding.outcome = outcome;
    binding.transportRequestId = transportRequestId;
    this.persist();
  }

  /** Called only from the authenticated worker broker before its ordinary TTL prune.
   * This is historical status, not a grant, verifier result or replay permission. */
  retainNativeTerminalReceipt(job: AgentCoreJob): void {
    const id = job.nativeRequest?.approvalRequestId;
    if (!id || job.backend !== "agentcore.native" || job.completedAt === undefined ||
        job.status === "queued" || job.status === "leased") return;
    const item = this.pending.get(id);
    const binding = item?.nativeContinuation;
    if (!item || !binding || binding.outcome !== "dispatched" ||
        binding.transportRequestId !== job.requestId ||
        item.request.subjectId !== job.subjectId || item.request.projectId !== job.projectId) return;
    const receipt: RetainedNativeReceipt = {
      requestId: job.requestId, status: job.status, completedAt: job.completedAt,
      ...(typeof job.result?.testsPassed === "boolean" ? { testsPassed: job.result.testsPassed } : {}),
      uncertainExecution: job.status === "expired" && job.leasedAt !== undefined,
    };
    if (binding.terminalReceipt) {
      if (!isDeepStrictEqual(binding.terminalReceipt, receipt)) throw new Error("terminal receipt conflict");
      return;
    }
    binding.terminalReceipt = receipt;
    try { this.persist(); }
    catch (error) { delete binding.terminalReceipt; throw error; }
  }

  private persistDeliveryChanges(now: number): void {
    if (this.refreshDeliveryEvents(now)) {
      this.persist(now);
      this.deliverySignal.emit("change");
    }
  }

  acknowledgeDelivery(subjectId: string, requestId: string, eventId: string, now = Date.now()): ApprovalDeliveryEvent {
    const item = this.ownedApproval(subjectId, requestId);
    this.persistDeliveryChanges(now);
    const event = now-item.requestedAt<DELIVERY_RETENTION_MS ? item.deliveryEvents?.find((e) => e.eventId === eventId) : undefined;
    if (!event) throw new Error("Unknown approval event");
    if (event.acknowledgedAt === undefined) {
      event.acknowledgedAt = now;
      try {
        this.persist(now);
      } catch (error) {
        delete event.acknowledgedAt;
        throw error;
      }
    }
    return structuredClone(event);
  }

  /** Long-poll the authenticated request only, with a bounded waiter pool.
   * Status is rechecked after wakeup; an event does not grant authority. */
  async waitForApproval(subjectId: string, requestId: string, waitMs = 15000, signal?: AbortSignal): Promise<ApprovalStatusDetails & { events: ApprovalDeliveryEvent[]; timedOut: boolean }> {
    this.ownedApproval(subjectId, requestId);
    const deadline = Date.now() + Math.min(20000, Math.max(0, waitMs));
    const read = (): ApprovalStatusDetails & { events: ApprovalDeliveryEvent[] } => ({
      ...this.getStatusDetails(this.ownedApproval(subjectId, requestId).requestId)!,
      events: this.deliveryEvents(subjectId, requestId),
    });
    let result = read();
    if (result.status !== "pending" || result.events.length || Date.now() >= deadline) {
      return { ...result, timedOut: result.status === "pending" };
    }
    if (this.activeWaiters >= MAX_APPROVAL_WAITERS) throw new Error("Approval wait capacity reached; retry with approval_status");
    this.activeWaiters++;
    try {
      while (result.status === "pending" && !result.events.length && Date.now() < deadline && !signal?.aborted) {
        await new Promise<void>((resolve) => {
          const wake = (): void => {
            clearTimeout(timer);
            this.deliverySignal.removeListener("change", wake);
            signal?.removeEventListener("abort", wake);
            resolve();
          };
          const timer = setTimeout(wake, Math.max(1, Math.min(deadline, result.expiresAt) - Date.now()));
          this.deliverySignal.once("change", wake);
          signal?.addEventListener("abort", wake, { once: true });
          if (signal?.aborted) wake();
        });
        result = read();
      }
      return { ...result, timedOut: result.status === "pending" };
    } finally {
      this.activeWaiters--;
    }
  }

  getGrant(grantId: string): CapabilityGrant | undefined {
    return this.grants.get(grantId);
  }

  findVerifiedOtpProof(query: {
    subjectId: string; projectId: string; profileId?: string; workflowId?: string;
    planId?: string; planSha256?: string; capability?: Capability; path?: string;
    writeTargets?: string[]; command?: CommandSpec; networkTarget?: string; task?: string;
    workflowRootScope?: boolean;
  }, now = Date.now()): VerifiedOtpProof | undefined {
    this.pruneExpired(now);
    return [...this.verifiedOtpProofs.values()].find(proof => {
      const grant = this.grants.get(proof.grantId);
      if (!grant || proof.scopeDigest !== grantScopeDigest(grant) || proof.expiresAt <= now || proof.uses >= proof.maxUses || grant.revokedAt !== undefined || grant.expiresAt <= now || grant.uses >= grant.maxUses) return false;
      if (proof.subjectId !== query.subjectId || proof.projectId !== query.projectId) return false;
      if (query.workflowId && (!proof.profileId || !query.profileId || !proof.planId || !query.planId || !proof.planSha256 || !query.planSha256 || !proof.scopeDigest)) return false;
      for (const key of ["profileId", "workflowId", "planId"] as const) if (proof[key] !== query[key]) return false;
      if (proof.planSha256?.toLowerCase() !== query.planSha256?.toLowerCase()) return false;
      if (proof.writeTargets?.length && !isDeepStrictEqual([...proof.writeTargets].sort(), query.writeTargets ? [...query.writeTargets].sort() : undefined)) return false;
      if (proof.task && !query.task) return false;
      if (query.capability && !grantMatches({...query,capability:query.capability},grant,now,query.profileId)) return false;
      return true;
    });
  }

  private refreshUsageAudit(now:number):void {
    const proofByRequest=new Map([...this.verifiedOtpProofs.values()].map(proof=>[proof.requestId,proof]));
    for(const item of this.pending.values()){
      const grant=item.grantId?this.grants.get(item.grantId):undefined;
      if(!grant)continue;
      const proof=proofByRequest.get(item.requestId);
      const proofUses=proof?.uses??null;
      if(!item.approvalChatId && proof?.chatId && grant.approvalChannel==="telegram-totp")
        item.approvalChatId=proof.chatId;
      if(!item.usageAudit){
        item.usageAudit={observedFrom:now,baselineGrantUses:grant.uses,baselineProofUses:proofUses,
          grantUses:grant.uses,proofUses,observations:[]};
        continue;
      }
      const a=item.usageAudit;
      if(!Number.isSafeInteger(grant.uses)||grant.uses<a.grantUses||grant.uses>grant.maxUses)
        throw new Error("Invalid approval usage counter");
      if(grant.uses>a.grantUses){
        a.observations.push({kind:"grant",observedAt:now,fromUses:a.grantUses,toUses:grant.uses});
        a.grantUses=grant.uses;
      }
      if(proofUses!==null){
        if(a.proofUses===null){
          a.baselineProofUses=proofUses;
          a.proofUses=proofUses;
        }else{
          if(proofUses<a.proofUses||!Number.isSafeInteger(proofUses)||proofUses>proof!.maxUses)
            throw new Error("Invalid OTP proof usage counter");
          if(proofUses>a.proofUses){
            a.observations.push({kind:"otp_proof",observedAt:now,fromUses:a.proofUses,toUses:proofUses});
            a.proofUses=proofUses;
          }
        }
      }
    }
  }

  /** Owner-only historical projection; contains no proof ID, OTP, command or
   * held payload. Listing is bounded; exact request reads include full audit.
   * Not a resume operation and not a source of authority. */
  approvalHistory(subjectId:string,requestId?:string,limit=100,now=Date.now()):Record<string,unknown>[] {
    const items=requestId?[this.ownedApproval(subjectId,requestId)]:
      [...this.pending.values()].filter(p=>p.request.subjectId===subjectId)
        .sort((a,b)=>b.requestedAt-a.requestedAt||b.requestId.localeCompare(a.requestId))
        .slice(0,Math.min(100,Math.max(1,limit)));
    return items.map(item=>{
      const grant=item.grantId?(this.grants.get(item.grantId) ?? this.historicalExpiredGrants.get(item.grantId)):undefined;
      const audit=item.usageAudit;
      return {requestId:item.requestId,projectId:item.request.projectId,requestedAt:item.requestedAt,
        decidedAt:item.decidedAt,status:this.getStatusDetails(item.requestId,now)?.status,
        grantStatus:this.getStatusDetails(item.requestId,now)?.grantStatus,scopeDigest:this.pendingScopeDigest(item.request),
        grantUses:grant?.uses,maxUses:grant?.maxUses,proofUses:audit?.proofUses??null,
        usageHistoryAvailable:Boolean(audit),activeDeliveryWindow:now-item.requestedAt<DELIVERY_RETENTION_MS,
        ...(requestId?{usageAudit:audit?structuredClone(audit):undefined,
          deliveryHistory:structuredClone(item.deliveryEvents??[]),
          continuation:item.nativeContinuation?structuredClone(item.nativeContinuation):undefined}:{} )};
    });
  }

  /** Only the same registered Telegram operator chat's approvals. No
   * historical inference from a different chat or a missing legacy proof. */
  telegramApprovalHistory(chatId:string,limit=20,now=Date.now()):Record<string,unknown>[] {
    return [...this.pending.values()].filter(item=>item.approvalChatId===chatId && item.status==="approved")
      .sort((a,b)=>(b.decidedAt??0)-(a.decidedAt??0)||b.requestId.localeCompare(a.requestId))
      .slice(0,Math.min(20,Math.max(1,limit))).map(item=>{
        const grant=item.grantId?(this.grants.get(item.grantId) ?? this.historicalExpiredGrants.get(item.grantId)):undefined;
        return {requestId:item.requestId,projectId:item.request.projectId,
          decidedAt:item.decidedAt,grantStatus:this.getStatusDetails(item.requestId,now)?.grantStatus,
          grantUses:grant?.uses,maxUses:grant?.maxUses,proofUses:item.usageAudit?.proofUses??null,
          grantExpiresAt:grant?.expiresAt};
      });
  }

  consumeOtpProof(proofId: string, now = Date.now()): boolean {
    const proof = this.verifiedOtpProofs.get(proofId);
    const grant = proof ? this.grants.get(proof.grantId) : undefined;
    if (!proof || !grant || grant.revokedAt !== undefined || grant.expiresAt <= now || proof.expiresAt <= now || proof.uses >= proof.maxUses) return false;
    proof.uses += 1;
    this.persist();
    return true;
  }

  pruneExpired(now = Date.now()): void {
    this.refreshUsageAudit(now);
    for (const [id, item] of this.pending) {
      if (now >= item.expiresAt && item.status === "pending") {
        item.status = "expired";
      }
    }
    for (const [id, proof] of this.verifiedOtpProofs) {
      if (proof.expiresAt <= now || proof.uses >= proof.maxUses) {
        this.verifiedOtpProofs.delete(id);
      }
    }
    if (this.verifiedOtpProofs.size > 500) {
      const oldestKeys = [...this.verifiedOtpProofs.keys()].slice(0, 100);
      for (const k of oldestKeys) this.verifiedOtpProofs.delete(k);
    }
  }
}
