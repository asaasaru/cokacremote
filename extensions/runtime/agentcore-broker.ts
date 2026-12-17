import { randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import { nativeRequestSchema, type NativeRequest } from "./native-request-schema.js";
import {isIsolatedPilot, isolatedPilotDenial} from "./isolated-pilot-policy.js";

import type { BackendId } from "./backend-health.js";

export type AgentCoreBackend = Extract<BackendId, "agentcore.native" | "agentcore.antigravity">;
export type AgentCorePlatform = "macos" | "windows";
export type AgentCoreReadOperation = "stat" | "sha256" | "text" | "git_status" | "plan_approval_check";

export interface AgentCoreBrokerStateSnapshot {
  version: 1;
  savedAt: number;
  devices: AgentCoreDeviceRegistration[];
  jobs: AgentCoreJob[];
}

export interface LegacyWorkflowOwner { subjectId: string; projectId: string; planSha256: string; }

export interface AgentCoreBrokerOptions {
  canAccessSubject?: (caller: string, owner: string) => boolean;
  authorizedSubjects?: (subject: string) => string[];
  legacyOwner?: (workflowId: string) => LegacyWorkflowOwner | undefined;
  stateFilePath?: string;
  deviceStaleMs?: number;
  jobTtlMs?: number;
  executionTimeoutMs?: number;
  completedRetentionMs?: number;
  maxJobs?: number;
}

export interface AgentCoreProjectRegistration {
  projectId: string;
  root: string;
  kind?: "git" | "directory";
}

export interface AgentCoreDeviceRegistration {
  deviceId: string;
  platform: AgentCorePlatform;
  version: string;
  fingerprint: string;
  projects: AgentCoreProjectRegistration[];
  backends: AgentCoreBackend[];
  nativeDirect?: boolean;
  otpExecutables?: string[];
  /** Digests measured by the authenticated worker, never agent-supplied paths. */
  otpExecutableDigests?: Record<string,string>;
  /** "pinned": worker enforces otp_executable_paths (abs path + SHA-256); "path": worker resolves via PATH. */
  otpPinMode?: "pinned" | "path";
  releaseId?: string;
  manifestDigest?: string;
  /** Live self-check against worker-declared manifest; not independent attestation. */
  releaseVerified?: boolean;
  workerPid?: number;
  workerStartedAt?: number;
  protocolVersion?: string;
  registeredAt: number;
  lastSeenAt: number;
}

export type AgentCoreJobStatus =
  | "queued"
  | "leased"
  | "completed"
  | "failed"
  | "blocked"
  | "cancelled"
  | "expired";

export interface AgentCoreSafeResult {
  summary?: string;
  output?: string;
  facts?: string[];
  changedPaths?: string[];
  deniedActions?: string[];
  evidencePaths?: string[];
  testsPassed?: boolean;
  errorCode?: string;
  errorMessage?: string;
}

export interface AgentCoreCollaborationOptions {
  enabled: boolean;
  maxRepairRounds?: number;
  budgetSec?: number;
}

export interface AgentCoreJobRequest {
  subjectId: string;
  providerLabel?: string;
  priority?: "urgent" | "normal";
  backend: AgentCoreBackend;
  projectId: string;
  task: string;
  capability: string;
  path?: string;
  command?: { executable: string; args: string[] };
  networkTarget?: string;
  actionDigest: string;
  probeRequired: boolean;
  readOperation?: AgentCoreReadOperation;
  maxBytes?: number;
  planId?: string;
  planSha256?: string;
  instruction?: string;
  timeoutSec?: number;
  collaboration?: AgentCoreCollaborationOptions;
  nativeRequest?: NativeRequest;
  principalApproval?: {grantId:string;requestId:string;subjectId:string;projectId:string;policyDigest:string;nativeRequestDigest:string;expiresAt:number;paths:string[]};
  otpCommandApproval?: {grantId:string;requestId:string;subjectId:string;projectId:string;executable:string;args:string[];expiresAt:number;approvalChannel?:string;nativeBinding?:import("./capability-policy.js").NativeExecutionBinding};
  otpWriteApproval?: {grantId:string;requestId:string;subjectId:string;projectId:string;path:string;paths?:string[];nativeRequestDigest:string;expiresAt:number};
  principalPolicyDigest?: string;
  estimatedTimeoutSec?: number;
  cancelRequested?: boolean;
  testIds?: string[];
  buildIds?: string[];
  deployIds?: string[];
  pipelineOnly?: boolean;
  cokaReleaseApproval?: {
    grantId: string;
    approvalRequestId: string;
    subjectId: string;
    action: "prepare" | "deploy";
    tag: string;
    fingerprint: string;
    batch: string;
    handoffSha256: string;
    expiresAt: number;
  };
  workflowAction?: "create" | "discuss" | "finalize" | "approve" | "run" | "resume" | "verify";
  workflowId?: string;
  approvalSignal?: "1";
  executionProfileId?: string;
  writeTargets?: string[];
  authorizedSubjects?: string[];
  legacyOwner?: LegacyWorkflowOwner;
}

export interface AgentCoreJob extends AgentCoreJobRequest {
  requestId: string;
  deviceId: string;
  projectRoot: string;
  status: AgentCoreJobStatus;
  issuedAt: number;
  expiresAt: number;
  queuedExpiresAt?: number;
  executionDeadline?: number;
  leasedAt?: number;
  completedAt?: number;
  result?: AgentCoreSafeResult;
}

export class AgentCorePersistenceError extends Error {
  constructor() { super("broker_state_unavailable"); }
}

export interface BrokerMaintenanceLease {
  leaseId: string;
  releaseTag: string;
  batch: string;
  fingerprint: string;
  grantId: string;
  ownerExecutor: string;
  deviceId?: string;
  requestId?: string;
  acquiredAt: number;
  expiresAt: number;
}

export class BrokerMaintenanceDrainError extends Error {
  readonly errorCode = "BROKER_MAINTENANCE_DRAIN";
  readonly maintenanceDeferred = true;
  readonly retryAfterMs: number;
  readonly lease?: {
    leaseId?: string;
    releaseTag: string;
    batch: string;
    expiresAt: number;
  };
  constructor(
    message: string,
    lease?: { leaseId?: string; releaseTag: string; batch: string; expiresAt: number },
    retryAfterMs = 5_000,
  ) {
    super(message);
    this.name = "BrokerMaintenanceDrainError";
    this.lease = lease;
    this.retryAfterMs = retryAfterMs;
  }
}

const maintenanceLeaseSchema = z.object({
  leaseId: z.string().min(1).max(128),
  releaseTag: z.string().regex(/^r-[a-f0-9]{16}$/),
  batch: z.string().regex(/^[a-fA-F0-9]{64}$/),
  fingerprint: z.string().regex(/^[a-fA-F0-9]{64}$/),
  grantId: z.string().min(1).max(128),
  ownerExecutor: z.string().min(1).max(128),
  deviceId: z.string().min(1).max(128).optional(),
  requestId: z.string().uuid().optional(),
  acquiredAt: z.number().int().nonnegative(),
  expiresAt: z.number().int().nonnegative(),
}).strict();

const text = z.string().min(1);
const timestamp = z.number().finite().nonnegative();
const backendSchema = z.enum(["agentcore.native", "agentcore.antigravity"]);
const resultSchema = z.object({
  summary: z.string().optional(), output: z.string().optional(),
  facts: z.array(z.string()).optional(), changedPaths: z.array(z.string()).optional(),
  deniedActions: z.array(z.string()).optional(), evidencePaths: z.array(z.string()).optional(),
  testsPassed: z.boolean().optional(), errorCode: z.string().optional(), errorMessage: z.string().optional(),
}).strict();
const deviceSchema = z.object({
  deviceId: text, platform: z.enum(["macos", "windows"]), version: text, fingerprint: text,
  projects: z.array(z.object({ projectId: text, root: text, kind:z.enum(["git","directory"]).optional() }).strict()),
  nativeDirect: z.boolean().optional(), backends: z.array(backendSchema), otpExecutables: z.array(text).max(64).optional(), otpExecutableDigests:z.record(z.string().regex(/^[A-Za-z0-9._+-]{1,64}$/),z.string().regex(/^[a-f0-9]{64}$/)).refine(v=>Object.keys(v).length<=64).optional(), otpPinMode: z.enum(["pinned","path"]).optional(), releaseId: text.optional(), manifestDigest: text.optional(), releaseVerified:z.boolean().optional(), workerPid: z.number().int().positive().optional(), workerStartedAt: timestamp.optional(), protocolVersion: text.optional(), registeredAt: timestamp, lastSeenAt: timestamp,
}).strict();
export const collaborationSchema = z.object({
  enabled: z.boolean(),
  maxRepairRounds: z.number().int().min(0).max(3).default(3),
  budgetSec: z.number().int().min(1).max(3600).default(900),
}).strict();

const jobSchema = z.object({
  subjectId: text, providerLabel: z.string().optional(), priority: z.enum(["urgent", "normal"]).optional(), backend: backendSchema,
  projectId: text, task: text, capability: text, path: z.string().optional(),
  command: z.object({ executable: text, args: z.array(z.string()) }).strict().optional(),
  networkTarget: z.string().optional(), actionDigest: text, probeRequired: z.boolean(),
  readOperation: z.enum(["stat", "sha256", "text", "git_status", "plan_approval_check"]).optional(),
  maxBytes: z.number().int().nonnegative().optional(), planId: z.string().optional(),
  timeoutSec: z.number().int().min(1).max(3600).optional(),
  collaboration: collaborationSchema.optional(),
  nativeRequest: nativeRequestSchema.optional(),
  principalApproval:z.object({grantId:z.string().uuid(),requestId:z.string().uuid(),subjectId:text,projectId:text,policyDigest:z.string().regex(/^[a-f0-9]{64}$/),nativeRequestDigest:z.string().regex(/^[a-f0-9]{64}$/),expiresAt:timestamp,paths:z.array(text).min(1).max(32)}).strict().optional(),
  otpCommandApproval:z.object({grantId:z.string().uuid(),requestId:z.string().uuid(),subjectId:text,projectId:text,executable:text,args:z.array(z.string()),expiresAt:timestamp,approvalChannel:z.string().optional(),nativeBinding:z.object({deviceId:text,projectRoot:text,executable:text,executableSha256:z.string().regex(/^[a-f0-9]{64}$/),workerReleaseId:text,workerManifestDigest:z.string().regex(/^[a-f0-9]{64}$/),serverPolicyDigest:z.string().regex(/^[a-f0-9]{64}$/)}).strict().optional()}).strict().optional(),
  otpWriteApproval:z.object({grantId:z.string().uuid(),requestId:z.string().uuid(),subjectId:text,projectId:text,path:text,paths:z.array(text).min(1).max(200).optional(),nativeRequestDigest:z.string().regex(/^[a-f0-9]{64}$/),expiresAt:timestamp}).strict().optional(),
  cokaReleaseApproval:z.object({grantId:text,approvalRequestId:z.string().uuid(),subjectId:text,batch:z.string().regex(/^[a-f0-9]{64}$/),handoffSha256:z.string().regex(/^[a-f0-9]{64}$/),tag:z.string().regex(/^r-[0-9a-f]{16}$/),fingerprint:z.string().regex(/^[a-f0-9]{64}$/),action:z.enum(["prepare","deploy"]),expiresAt:timestamp}).strict().optional(),
  principalPolicyDigest:z.string().regex(/^[a-f0-9]{64}$/).optional(),
  estimatedTimeoutSec: z.number().int().min(1).max(3600).optional(),
  cancelRequested: z.boolean().optional(),
  planSha256: z.string().optional(), instruction: z.string().optional(), testIds: z.array(z.string()).optional(),
  buildIds: z.array(z.string()).optional(), deployIds: z.array(z.string()).optional(), pipelineOnly: z.boolean().optional(),
  workflowAction: z.enum(["create", "discuss", "finalize", "approve", "run", "resume", "verify"]).optional(),
  workflowId: z.string().regex(/^wf-[A-Za-z0-9_-]{1,90}$/).optional(), approvalSignal: z.literal("1").optional(),
  executionProfileId: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/).optional(),
  writeTargets: z.array(text).max(1000).optional(),
  authorizedSubjects: z.array(text).max(128).optional(),
  legacyOwner: z.object({subjectId:text,projectId:text,planSha256:z.string().regex(/^[a-fA-F0-9]{64}$/)}).strict().optional(),
  requestId: z.string().uuid(), deviceId: text, projectRoot: text,
  status: z.enum(["queued", "leased", "completed", "failed", "blocked", "cancelled", "expired"]),
  issuedAt: timestamp, expiresAt: timestamp, queuedExpiresAt: timestamp,
  executionDeadline: timestamp.optional(), leasedAt: timestamp.optional(),
  completedAt: timestamp.optional(), result: resultSchema.optional(),
}).strict().refine((job) => {
  if (job.queuedExpiresAt < job.issuedAt) return false;
  if (job.status === "queued") return job.leasedAt === undefined && job.completedAt === undefined && job.result === undefined && job.expiresAt === job.queuedExpiresAt;
  if (job.status === "leased") return job.leasedAt !== undefined && job.executionDeadline !== undefined && job.executionDeadline >= job.leasedAt && job.expiresAt === job.executionDeadline && job.completedAt === undefined && job.result === undefined;
  return job.completedAt !== undefined && (job.status === "expired" || job.result !== undefined);
});
const snapshotSchema = z.object({
  version: z.literal(1), savedAt: timestamp,
  devices: z.array(deviceSchema), jobs: z.array(jobSchema),
}).strict();

function normalizeHostPath(platform: AgentCorePlatform, value: string): string {
  let normalized = value.trim().normalize("NFC").replace(/\\/g, "/").replace(/\/+$/, "");
  if (platform === "windows" || /^\/users\//i.test(normalized)) {
    normalized = normalized.toLowerCase();
  }
  return normalized;
}

function pathWithin(platform: AgentCorePlatform, root: string, target: string): boolean {
  const base = normalizeHostPath(platform, root);
  const value = normalizeHostPath(platform, target);
  return value === base || value.startsWith(`${base}/`);
}

function cloneDevice(device: AgentCoreDeviceRegistration): AgentCoreDeviceRegistration {
  return {
    ...device,
    otpExecutableDigests: device.otpExecutableDigests ? {...device.otpExecutableDigests} : undefined,
    projects: device.projects.map((project) => ({ ...project })),
    backends: [...device.backends],
  };
}

function cloneResult(result?: AgentCoreSafeResult): AgentCoreSafeResult | undefined {
  if (!result) return undefined;
  return {
    ...result,
    facts: result.facts ? [...result.facts] : undefined,
    changedPaths: result.changedPaths ? [...result.changedPaths] : undefined,
    deniedActions: result.deniedActions ? [...result.deniedActions] : undefined,
    evidencePaths: result.evidencePaths ? [...result.evidencePaths] : undefined,
  };
}

function arraysEqual(a?: string[], b?: string[]): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  if (a.length !== b.length) return false;
  return a.every((val, idx) => val === b[idx]);
}

function resultsEqual(a?: AgentCoreSafeResult, b?: AgentCoreSafeResult): boolean {
  if (!a && !b) return true;
  if (!a || !b) return false;
  return (
    a.summary === b.summary &&
    a.output === b.output &&
    a.errorCode === b.errorCode &&
    a.errorMessage === b.errorMessage &&
    a.testsPassed === b.testsPassed &&
    arraysEqual(a.facts, b.facts) &&
    arraysEqual(a.changedPaths, b.changedPaths) &&
    arraysEqual(a.deniedActions, b.deniedActions) &&
    arraysEqual(a.evidencePaths, b.evidencePaths)
  );
}

function priorityRank(job: AgentCoreJob): number {
  return job.priority === "urgent" ? 0 : 1;
}

function cloneJob(job: AgentCoreJob): AgentCoreJob {
  return {
    ...job,
    collaboration: job.collaboration ? { ...job.collaboration } : undefined,
    command: job.command
      ? { executable: job.command.executable, args: [...job.command.args] }
      : undefined,
    testIds: job.testIds ? [...job.testIds] : undefined,
    buildIds: job.buildIds ? [...job.buildIds] : undefined,
    deployIds: job.deployIds ? [...job.deployIds] : undefined,
    cokaReleaseApproval: job.cokaReleaseApproval ? { ...job.cokaReleaseApproval } : undefined,
    nativeRequest: job.nativeRequest ? structuredClone(job.nativeRequest) : undefined,
    principalApproval: job.principalApproval ? structuredClone(job.principalApproval) : undefined,
    otpCommandApproval: job.otpCommandApproval ? structuredClone(job.otpCommandApproval) : undefined,
    otpWriteApproval: job.otpWriteApproval ? structuredClone(job.otpWriteApproval) : undefined,
    writeTargets: job.writeTargets ? [...job.writeTargets] : undefined,
    authorizedSubjects: job.authorizedSubjects ? [...job.authorizedSubjects] : undefined,
    legacyOwner: job.legacyOwner ? {...job.legacyOwner} : undefined,
    result: cloneResult(job.result),
  };
}

export class AgentCoreBroker {
  private readonly devices = new Map<string, AgentCoreDeviceRegistration>();
  private readonly jobs = new Map<string, AgentCoreJob>();
  private readonly deviceStaleMs: number;
  private readonly jobTtlMs: number;
  private readonly completedRetentionMs: number;
  private readonly maxJobs: number;
  private readonly executionTimeoutMs: number;
  private readonly stateFilePath: string | undefined;
  private persistenceUncertain = false;
  private maintenanceLease: BrokerMaintenanceLease | undefined;
  private readonly waiters = new Set<() => void>();
  private readonly resultWaiters = new Map<string, Set<() => void>>();
  private readonly canAccessSubject?: (caller: string, owner: string) => boolean;
  private readonly authorizedSubjects?: (subject: string) => string[];
  private readonly legacyOwner?: (workflowId: string) => LegacyWorkflowOwner | undefined;

  validatePrincipalApproval?: (job:AgentCoreJob,now:number)=>boolean;
  private nativeReadinessHandler?:()=>void;
  private beforeTerminalPrune?: (job: AgentCoreJob) => void;

  /** Preserve minimal owner-bound approval evidence before discarding full job output. */
  setBeforeTerminalPrune(handler: (job: AgentCoreJob) => void): void {
    this.beforeTerminalPrune = handler;
  }

  /** Existing authenticated worker registration/reconnection event. No
   * timer or remote status request is introduced. */
  setNativeReadinessHandler(handler:()=>void):void {
    this.nativeReadinessHandler=handler;
  }

  private notifyNativeReady(device:AgentCoreDeviceRegistration):void {
    if(!device.nativeDirect||!device.backends.includes("agentcore.native")||!this.nativeReadinessHandler)return;
    const notify=this.nativeReadinessHandler;
    queueMicrotask(()=>{try {this.assertAvailable();notify();}catch{
      console.warn("native readiness reconciliation failed");
    }});
  }

  private assertAvailable(): void {
    if (this.persistenceUncertain) throw new AgentCorePersistenceError();
  }

  constructor(
    private readonly configuredDeviceIds: ReadonlySet<string>,
    deviceStaleMsOrOptions?: number | AgentCoreBrokerOptions,
    jobTtlMs = 15 * 60_000,
    completedRetentionMs = 60 * 60_000,
    maxJobs = 1_000,
    executionTimeoutMs = 15 * 60_000,
    stateFilePath?: string,
  ) {
    if (typeof deviceStaleMsOrOptions === "object" && deviceStaleMsOrOptions !== null) {
      this.deviceStaleMs = deviceStaleMsOrOptions.deviceStaleMs ?? 90_000;
      this.jobTtlMs = deviceStaleMsOrOptions.jobTtlMs ?? 15 * 60_000;
      this.completedRetentionMs = deviceStaleMsOrOptions.completedRetentionMs ?? 60 * 60_000;
      this.maxJobs = deviceStaleMsOrOptions.maxJobs ?? 1_000;
      this.executionTimeoutMs = deviceStaleMsOrOptions.executionTimeoutMs ?? 15 * 60_000;
      this.stateFilePath = deviceStaleMsOrOptions.stateFilePath;
      this.canAccessSubject = deviceStaleMsOrOptions.canAccessSubject;
      this.authorizedSubjects = deviceStaleMsOrOptions.authorizedSubjects;
      this.legacyOwner = deviceStaleMsOrOptions.legacyOwner;
    } else {
      this.deviceStaleMs =
        typeof deviceStaleMsOrOptions === "number" ? deviceStaleMsOrOptions : 90_000;
      this.jobTtlMs = jobTtlMs;
      this.completedRetentionMs = completedRetentionMs;
      this.maxJobs = maxJobs;
      this.executionTimeoutMs = executionTimeoutMs;
      this.stateFilePath = stateFilePath;
    }
    this.loadSync();
  }

  hasPersistence(): boolean {
    return Boolean(this.stateFilePath);
  }

  private loadSync(): void {
    if (!this.stateFilePath) return;
    let parsed: unknown;
    try {
      const stat = fs.lstatSync(this.stateFilePath);
      if (!stat.isFile() || (stat.mode & 0o077) !== 0) throw new Error("unsafe state file");
      parsed = JSON.parse(fs.readFileSync(this.stateFilePath, "utf8"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
      throw new Error("corrupt_broker_state");
    }
    if (parsed && typeof parsed === "object" && "version" in parsed && parsed.version !== 1) {
      throw new Error("unsupported_state_version");
    }
    const decoded = snapshotSchema.safeParse(parsed);
    if (!decoded.success) throw new Error("corrupt_broker_state");
    const snapshot = decoded.data;
    const deviceIds = new Set(snapshot.devices.map((device) => device.deviceId));
    if (deviceIds.size !== snapshot.devices.length ||
        new Set(snapshot.jobs.map((job) => job.requestId)).size !== snapshot.jobs.length ||
        snapshot.jobs.some((job) => !deviceIds.has(job.deviceId))) {
      throw new Error("corrupt_broker_state");
    }
    for (const device of snapshot.devices) this.devices.set(device.deviceId, cloneDevice(device));
    for (const job of snapshot.jobs) this.jobs.set(job.requestId, cloneJob(job));
    this.loadMaintenanceLeaseSync();
  }

  private maintenanceFilePath(): string | undefined {
    return this.stateFilePath ? `${this.stateFilePath}.maintenance.json` : undefined;
  }

  private loadMaintenanceLeaseSync(): void {
    const file = this.maintenanceFilePath();
    if (!file) return;
    try {
      const stat = fs.lstatSync(file);
      if (!stat.isFile() || (stat.mode & 0o077) !== 0) return;
      const decoded = maintenanceLeaseSchema.safeParse(JSON.parse(fs.readFileSync(file, "utf8")));
      if (decoded.success) {
        this.maintenanceLease = { ...decoded.data };
      } else {
        try { fs.unlinkSync(file); } catch { /* ignore */ }
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        // Corrupt or unreadable maintenance sidecar: fail-safe by ignoring stale sidecar.
        try { fs.unlinkSync(file); } catch { /* ignore */ }
      }
    }
  }

  private persistMaintenanceLeaseSync(): void {
    this.assertAvailable();
    const file = this.maintenanceFilePath();
    if (!file) return;
    if (!this.maintenanceLease) {
      try { fs.unlinkSync(file); } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw new AgentCorePersistenceError();
      }
      return;
    }
    const dir = path.dirname(file);
    const tempPath = `${file}.tmp.${randomUUID()}`;
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const fd = fs.openSync(tempPath, "wx", 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify(this.maintenanceLease), "utf8");
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      fs.renameSync(tempPath, file);
    } catch {
      try { fs.unlinkSync(tempPath); } catch { /* ignore */ }
      throw new AgentCorePersistenceError();
    }
  }

  getMaintenanceLease(now = Date.now()): BrokerMaintenanceLease | undefined {
    if (this.maintenanceLease && this.maintenanceLease.expiresAt <= now) {
      this.maintenanceLease = undefined;
      try { this.persistMaintenanceLeaseSync(); } catch { /* best-effort expiry cleanup */ }
    }
    return this.maintenanceLease ? { ...this.maintenanceLease } : undefined;
  }

  acquireMaintenanceLease(
    input: {
      releaseTag: string;
      batch: string;
      fingerprint: string;
      grantId: string;
      ownerExecutor: string;
      deviceId?: string;
      requestId?: string;
      ttlSec?: number;
    },
    now = Date.now(),
  ): BrokerMaintenanceLease {
    this.assertAvailable();
    this.prune(now);
    const ttlSec = input.ttlSec ?? 300;
    if (!Number.isInteger(ttlSec) || ttlSec < 10 || ttlSec > 1800) {
      throw new Error("Invalid maintenance lease TTL (10..1800s required)");
    }
    const current = this.getMaintenanceLease(now);
    if (current) {
      const sameOwner =
        current.releaseTag === input.releaseTag &&
        current.batch.toLowerCase() === input.batch.toLowerCase() &&
        current.fingerprint.toLowerCase() === input.fingerprint.toLowerCase() &&
        current.grantId === input.grantId &&
        current.ownerExecutor === input.ownerExecutor;
      if (!sameOwner) {
        throw new BrokerMaintenanceDrainError(
          `Broker maintenance drain lease is already held by ${current.releaseTag} (batch=${current.batch.slice(0, 12)})`,
          {
            leaseId: current.leaseId,
            releaseTag: current.releaseTag,
            batch: current.batch,
            expiresAt: current.expiresAt,
          },
        );
      }
      const prev = { ...current };
      this.maintenanceLease = {
        ...current,
        expiresAt: now + ttlSec * 1000,
      };
      try {
        this.persistMaintenanceLeaseSync();
      } catch (err) {
        this.maintenanceLease = prev;
        throw err;
      }
      return { ...this.maintenanceLease };
    }
    const lease = maintenanceLeaseSchema.parse({
      leaseId: `maint-${randomUUID()}`,
      releaseTag: input.releaseTag,
      batch: input.batch.toLowerCase(),
      fingerprint: input.fingerprint.toLowerCase(),
      grantId: input.grantId,
      ownerExecutor: input.ownerExecutor,
      deviceId: input.deviceId,
      requestId: input.requestId,
      acquiredAt: now,
      expiresAt: now + ttlSec * 1000,
    });
    this.maintenanceLease = lease;
    try {
      this.persistMaintenanceLeaseSync();
    } catch (err) {
      this.maintenanceLease = undefined;
      throw err;
    }
    return { ...lease };
  }

  releaseMaintenanceLease(
    selector: { leaseId?: string; releaseTag?: string; grantId?: string; ownerExecutor?: string; force?: boolean },
    now = Date.now(),
  ): { released: boolean; previous?: BrokerMaintenanceLease } {
    this.assertAvailable();
    const current = this.getMaintenanceLease(now);
    if (!current) return { released: false };
    if (!selector.force) {
      const matches =
        (selector.leaseId !== undefined && selector.leaseId === current.leaseId) ||
        (selector.grantId !== undefined &&
          selector.grantId === current.grantId &&
          (selector.releaseTag === undefined || selector.releaseTag === current.releaseTag)) ||
        (selector.ownerExecutor !== undefined &&
          selector.ownerExecutor === current.ownerExecutor &&
          selector.releaseTag !== undefined &&
          selector.releaseTag === current.releaseTag);
      if (!matches) {
        throw new Error("Maintenance lease selector mismatch; release refused");
      }
    }
    const previous = { ...current };
    this.maintenanceLease = undefined;
    try {
      this.persistMaintenanceLeaseSync();
    } catch (err) {
      this.maintenanceLease = previous;
      throw err;
    }
    for (const notify of [...this.waiters]) notify();
    return { released: true, previous };
  }

  private activeReleaseDeployJob(includeQueued = false): AgentCoreJob | undefined {
    return [...this.jobs.values()].find(
      (candidate) =>
        (candidate.status === "leased" || (includeQueued && candidate.status === "queued")) &&
        candidate.task === "coka.release" &&
        candidate.cokaReleaseApproval?.action === "deploy",
    );
  }

  maintenanceStatus(now = Date.now()): {
    active: boolean;
    lease: BrokerMaintenanceLease | null;
    activeReleaseRequestId: string | null;
    nonterminalCount: number;
    leasedCount: number;
    queuedCount: number;
    nonterminalOtherCount: number;
  } {
    this.prune(now);
    const lease = this.getMaintenanceLease(now) ?? null;
    const activeRelease = this.activeReleaseDeployJob(true);
    const nonterminal = [...this.jobs.values()].filter(
      (j) => j.status === "queued" || j.status === "leased",
    );
    const leasedCount = nonterminal.filter((j) => j.status === "leased").length;
    const queuedCount = nonterminal.filter((j) => j.status === "queued").length;
    const nonterminalOtherCount = nonterminal.filter(
      (j) => !activeRelease || j.requestId !== activeRelease.requestId,
    ).length;
    return {
      active: Boolean(lease || activeRelease),
      lease,
      activeReleaseRequestId: activeRelease?.requestId ?? null,
      nonterminalCount: nonterminal.length,
      leasedCount,
      queuedCount,
      nonterminalOtherCount,
    };
  }

  private persistSync(): void {
    this.assertAvailable();
    if (!this.stateFilePath) return;
    const dir = path.dirname(this.stateFilePath);
    const tempPath = `${this.stateFilePath}.tmp.${randomUUID()}`;
    let directoryFd: number | undefined;
    let renamed = false;
    try {
      fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      const snapshot: AgentCoreBrokerStateSnapshot = {
        version: 1, savedAt: Date.now(),
        // Digest attestation is live worker evidence, not durable state: after a
        // broker restart require a fresh authenticated registration. Omitting it
        // also keeps old rollback readers compatible with the snapshot schema.
        devices: [...this.devices.values()].map(device=>{
          const {otpExecutableDigests: _liveAttestation,releaseVerified: _liveReleaseCheck,...persisted}=cloneDevice(device);
          return persisted;
        }),
        jobs: [...this.jobs.values()].map(cloneJob),
      };
      directoryFd = fs.openSync(dir, "r");
      const fd = fs.openSync(tempPath, "wx", 0o600);
      try {
        fs.writeFileSync(fd, JSON.stringify(snapshot), "utf8");
        fs.fsyncSync(fd);
      } finally { fs.closeSync(fd); }
      fs.renameSync(tempPath, this.stateFilePath);
      renamed = true;
      fs.fsyncSync(directoryFd);
    } catch {
      // After rename, disk may contain the new state. Refuse further work until
      // restart loads the authoritative snapshot instead of retrying stale memory.
      if (renamed) this.persistenceUncertain = true;
      throw new AgentCorePersistenceError();
    } finally {
      if (directoryFd !== undefined) {
        try { fs.closeSync(directoryFd); } catch { /* preserve the write error */ }
      }
      try { fs.unlinkSync(tempPath); } catch { /* absent after rename */ }
    }
  }

  enabled(): boolean {
    return this.configuredDeviceIds.size > 0;
  }

  register(
    input: Omit<AgentCoreDeviceRegistration, "registeredAt" | "lastSeenAt">,
    now = Date.now(),
  ): AgentCoreDeviceRegistration {
    this.assertAvailable();
    if (!this.configuredDeviceIds.has(input.deviceId)) {
      throw new Error("AgentCore device is not configured");
    }
    const previous = this.devices.get(input.deviceId);
    const device: AgentCoreDeviceRegistration = {
      ...input,
      otpExecutableDigests: input.otpExecutableDigests ? {...input.otpExecutableDigests} : undefined,
      projects: input.projects.map((project) => ({ ...project })),
      backends: [...input.backends],
      registeredAt: previous?.registeredAt ?? now,
      lastSeenAt: now,
    };
    this.devices.set(device.deviceId, device);
    try {
      this.persistSync();
    } catch (err) {
      if (previous) {
        this.devices.set(input.deviceId, previous);
      } else {
        this.devices.delete(input.deviceId);
      }
      throw err;
    }
    // Pinned executable attestation is restored by a fresh registration
    // after a broker restart. A true transition can unblock a held action.
    if(!previous || now-previous.lastSeenAt>this.deviceStaleMs ||
      previous.releaseVerified!==device.releaseVerified ||
      JSON.stringify(previous.otpExecutableDigests??null)!==JSON.stringify(device.otpExecutableDigests??null) ||
      previous.nativeDirect!==device.nativeDirect ||
      JSON.stringify(previous.projects)!==JSON.stringify(device.projects) ||
      JSON.stringify(previous.backends)!==JSON.stringify(device.backends) ||
      previous.releaseId!==device.releaseId || previous.manifestDigest!==device.manifestDigest)
      this.notifyNativeReady(device);
    return cloneDevice(device);
  }

  heartbeat(deviceId: string, now = Date.now()): AgentCoreDeviceRegistration {
    this.assertAvailable();
    const device = this.devices.get(deviceId);
    if (!device || !this.configuredDeviceIds.has(deviceId)) {
      throw new Error("AgentCore device is not registered");
    }
    const previousLastSeen = device.lastSeenAt;
    device.lastSeenAt = now;
    try {
      this.persistSync();
    } catch (error) {
      device.lastSeenAt = previousLastSeen;
      throw error;
    }
    if(now-previousLastSeen>this.deviceStaleMs)this.notifyNativeReady(device);
    return cloneDevice(device);
  }

  private touchDevice(deviceId: string, now: number): void {
    const device = this.devices.get(deviceId);
    if (!device || !this.configuredDeviceIds.has(deviceId)) {
      throw new Error("AgentCore device is not registered");
    }
    const reconnected=now-device.lastSeenAt>this.deviceStaleMs;
    device.lastSeenAt = now;
    // poll/complete already authenticated the registered device. The
    // readiness hint does not mutate approvals or bypass dispatch checks.
    if(reconnected)this.notifyNativeReady(device);
  }

  activeDevices(now = Date.now()): AgentCoreDeviceRegistration[] {
    this.assertAvailable();
    return [...this.devices.values()]
      .filter((device) => this.configuredDeviceIds.has(device.deviceId) && now - device.lastSeenAt <= this.deviceStaleMs)
      .map(cloneDevice);
  }

  registeredDevices(now = Date.now()): AgentCoreDeviceRegistration[] {
    this.assertAvailable();
    return [...this.devices.values()].filter((device) => this.configuredDeviceIds.has(device.deviceId)).map((device) => ({
      ...cloneDevice(device),
      backends:
        now - device.lastSeenAt <= this.deviceStaleMs ? [...device.backends] : [],
    }));
  }

  private candidates(
    backend: AgentCoreBackend,
    projectId: string,
    targetPath: string | undefined,
    now: number,
  ): Array<{ device: AgentCoreDeviceRegistration; project: AgentCoreProjectRegistration }> {
    // An offline known project must not be substituted with another device's directory.
    const knownProject = this.registeredDevices(now).some(device => device.projects.some(project => project.projectId === projectId));
    return this.activeDevices(now)
      .filter((device) => device.backends.includes(backend))
      .flatMap((device) =>
        device.projects
          .filter(
            (project) =>
              (project.projectId === projectId ||
                (!knownProject && project.kind === "directory" && !!targetPath && pathWithin(device.platform, project.root, targetPath))) &&
              (!targetPath || pathWithin(device.platform, project.root, targetPath)),
          )
          .map((project) => ({ device, project })),
      )
      .sort((a, b) => {
        // A3: root specificity is the primary tie-break — the longest
        // registered root containing the target path wins; lastSeenAt only
        // breaks remaining ties. Without a target path every candidate has
        // specificity 0, so exact-projectId routing keeps its old behaviour.
        const specificity = (candidate: { device: AgentCoreDeviceRegistration; project: AgentCoreProjectRegistration }) =>
          targetPath && pathWithin(candidate.device.platform, candidate.project.root, targetPath)
            ? candidate.project.root.length
            : 0;
        return specificity(b) - specificity(a) || b.device.lastSeenAt - a.device.lastSeenAt;
      });
  }

  canRoute(
    backend: AgentCoreBackend,
    projectId: string,
    targetPath?: string,
    now = Date.now(),
  ): boolean {
    return this.candidates(backend, projectId, targetPath, now).length > 0;
  }

  enqueue(request: AgentCoreJobRequest, now = Date.now(), requiredDeviceId?: string): AgentCoreJob {
    if (request.timeoutSec !== undefined && (!Number.isInteger(request.timeoutSec) || request.timeoutSec < 1 || request.timeoutSec > 3600)) throw new Error("Invalid AGY execution budget");
    if (request.collaboration !== undefined) {
      collaborationSchema.parse(request.collaboration);
    }
    this.prune(now);
    const activeLease = this.getMaintenanceLease(now);
    const activeRelease = this.activeReleaseDeployJob(true);
    const isMatchingRelease =
      request.task === "coka.release" &&
      request.cokaReleaseApproval?.action === "deploy" &&
      activeLease !== undefined &&
      !activeRelease &&
      request.cokaReleaseApproval.tag === activeLease.releaseTag &&
      request.cokaReleaseApproval.batch.toLowerCase() === activeLease.batch.toLowerCase() &&
      request.cokaReleaseApproval.fingerprint.toLowerCase() === activeLease.fingerprint.toLowerCase() &&
      request.cokaReleaseApproval.grantId === activeLease.grantId;
    if ((activeLease || activeRelease) && !isMatchingRelease) {
      const leaseInfo = activeLease
        ? {
            leaseId: activeLease.leaseId,
            releaseTag: activeLease.releaseTag,
            batch: activeLease.batch,
            expiresAt: activeLease.expiresAt,
          }
        : activeRelease?.cokaReleaseApproval
          ? {
              releaseTag: activeRelease.cokaReleaseApproval.tag,
              batch: activeRelease.cokaReleaseApproval.batch,
              expiresAt: activeRelease.executionDeadline ?? activeRelease.expiresAt,
            }
          : undefined;
      throw new BrokerMaintenanceDrainError(
        `Broker is draining for Coka release${leaseInfo ? ` ${leaseInfo.releaseTag}` : ""}; new jobs are deferred until cutover completes`,
        leaseInfo,
      );
    }
    const candidates = this.candidates(request.backend, request.projectId, request.path, now);
    const selected = requiredDeviceId ? candidates.find(candidate => candidate.device.deviceId === requiredDeviceId) : candidates[0];
    if (!selected) {
      throw new Error(
        `No active AgentCore device is registered for ${request.backend} project=${request.projectId}`,
      );
    }
    if(isIsolatedPilot(selected.project.projectId,selected.device.deviceId)){
      const native=request.nativeRequest;
      const denial=isolatedPilotDenial({projectId:selected.project.projectId,deviceId:selected.device.deviceId,root:selected.project.root,op:native?.op,
        executable:native?.op==="exec"?native.executable:undefined,args:native?.op==="exec"?native.args:undefined,
        timeoutSec:request.timeoutSec,cleanup:native?.op==="exec"?native.cleanup:undefined});
      if(denial || request.projectId!==selected.project.projectId || request.backend!=="agentcore.native" ||
         native?.op!=="exec" || !native.approvalRequestId ||
         !(request.principalApproval || request.otpCommandApproval))
        throw new Error(denial??"Isolated Plan requires verified Native human approval");
    }
    // A3 pre-diagnosis: mirror the worker's ROUTING_PROJECT_KIND_MISMATCH
    // check (run_broker_client.execute_job) at submission time, so a CPAA/AGY
    // mutation is never queued onto a directory scope only to fail after the
    // worker starts it. Native requests, workflow actions and project reads
    // are exempt exactly as on the worker; the native path is untouched.
    const isMutationJob = !request.nativeRequest && !request.workflowAction && request.task !== "project.read";
    if (isMutationJob && selected.project.kind === "directory") {
      const error = new Error(
        `Routing pre-diagnosis: CPAA/AGY executor cannot run on a directory scope: project ${request.projectId} is a directory scope.`,
      ) as Error & { errorCode: string; facts: string[] };
      error.errorCode = "ROUTING_PROJECT_KIND_MISMATCH";
      error.facts = [
        `selectedExecutor=${request.backend} (mutation path)`,
        `selectedDevice=${selected.device.deviceId}`,
        "projectKind=directory",
        "fallback=native host tools (native-direct-v1) for host operations on this root, or register the root as a Git project with a manifest",
      ];
      throw error;
    }
    if (this.jobs.size >= this.maxJobs) {
      throw new Error("AgentCore broker job capacity reached");
    }
    let inheritedCollaboration = request.collaboration;
    if (request.workflowId && (request.workflowAction === "run" || request.workflowAction === "resume")) {
      const prevJob = [...this.jobs.values()]
        .filter((j) => j.workflowId === request.workflowId && j.projectId === request.projectId && j.backend === request.backend && (j.subjectId === request.subjectId || this.canAccessSubject?.(request.subjectId, j.subjectId)) && (j.collaboration || j.workflowAction === "create"))
        .sort((a, b) => b.issuedAt - a.issuedAt)[0];
      if (prevJob?.collaboration) {
        if (request.collaboration) {
          const reqNorm = {
            enabled: request.collaboration.enabled,
            maxRepairRounds: request.collaboration.maxRepairRounds ?? 3,
            budgetSec: request.collaboration.budgetSec ?? 900,
          };
          const prevNorm = {
            enabled: prevJob.collaboration.enabled,
            maxRepairRounds: prevJob.collaboration.maxRepairRounds ?? 3,
            budgetSec: prevJob.collaboration.budgetSec ?? 900,
          };
          if (
            reqNorm.enabled !== prevNorm.enabled ||
            reqNorm.maxRepairRounds !== prevNorm.maxRepairRounds ||
            reqNorm.budgetSec !== prevNorm.budgetSec
          ) {
            throw new Error("Cannot override workflow collaboration options");
          }
        } else {
          inheritedCollaboration = { ...prevJob.collaboration };
        }
      }
    }
    const job: AgentCoreJob = {
      ...request,
      collaboration: inheritedCollaboration
        ? {
            enabled: inheritedCollaboration.enabled,
            maxRepairRounds: inheritedCollaboration.maxRepairRounds ?? 3,
            budgetSec: inheritedCollaboration.budgetSec ?? 900,
          }
        : undefined,
      authorizedSubjects: [...new Set(this.authorizedSubjects?.(request.subjectId) ?? [request.subjectId])],
      legacyOwner: request.workflowId ? this.legacyOwner?.(request.workflowId) : undefined,
      writeTargets: request.writeTargets ? [...request.writeTargets] : undefined,
      command: request.command
        ? { executable: request.command.executable, args: [...request.command.args] }
        : undefined,
      testIds: request.testIds ? [...request.testIds] : undefined,
      requestId: randomUUID(),
      deviceId: selected.device.deviceId,
      projectRoot: selected.project.root,
      status: "queued",
      issuedAt: now,
      queuedExpiresAt: now + this.jobTtlMs,
      expiresAt: now + this.jobTtlMs,
    };
    this.jobs.set(job.requestId, job);
    try {
      this.persistSync();
    } catch (err) {
      this.jobs.delete(job.requestId);
      throw err;
    }
    for (const notify of [...this.waiters]) notify();
    return cloneJob(job);
  }

  async waitForJob(deviceId: string, waitMs: number): Promise<AgentCoreJob | undefined> {
    const first=this.poll(deviceId);
    if(first || waitMs===0)return first;
    return new Promise((resolve,reject)=>{
      const finish=(job?:AgentCoreJob)=>{clearTimeout(timer);this.waiters.delete(notify);resolve(job);};
      const notify=()=>{try{const job=this.poll(deviceId);if(job)finish(job);}catch(error){clearTimeout(timer);this.waiters.delete(notify);reject(error);}};
      const timer=setTimeout(()=>finish(),Math.min(waitMs,10000));
      this.waiters.add(notify);
    });
  }

  poll(deviceId: string, now = Date.now()): AgentCoreJob | undefined {
    this.touchDevice(deviceId, now);
    this.prune(now);
    const activeReleaseDeploy = Boolean(this.activeReleaseDeployJob());
    const activeMaintenanceLease = this.getMaintenanceLease(now);
    if (activeReleaseDeploy) {
      return undefined;
    }
    const device = this.devices.get(deviceId)!;
    const queued = [...this.jobs.values()]
      .filter((candidate) => candidate.deviceId === deviceId && candidate.status === "queued")
      .sort((a, b) => priorityRank(a) - priorityRank(b) || a.issuedAt - b.issuedAt);
    // Path migration is not authorization to silently retarget an old request.
    // Only unleased work is blocked here; leased work must be reconciled.
    const obsolete = queued.filter(candidate => !device.backends.includes(candidate.backend) ||
      !device.projects.some(project => project.root === candidate.projectRoot &&
        (project.projectId === candidate.projectId || project.kind === "directory")));
    if (obsolete.length) {
      const previous = obsolete.map(cloneJob);
      for (const item of obsolete) {
        item.status = "blocked";
        item.completedAt = now;
        item.result = {summary:"Registration changed before lease",errorCode:"PROJECT_REGISTRATION_CHANGED",testsPassed:false};
      }
      try { this.persistSync(); } catch (error) {
        for (const item of previous) this.jobs.set(item.requestId,item);
        throw error;
      }
    }
    const job = queued.find((candidate) => {
      if (candidate.status !== "queued") return false;
      const release = candidate.task === "coka.release" && candidate.cokaReleaseApproval?.action === "deploy";
      // Admission is closed from the moment a deploy is queued. Existing
      // ordinary queued jobs must still lease and complete before cutover.
      if (!release) return true;
      if (activeMaintenanceLease && (
          candidate.cokaReleaseApproval?.tag !== activeMaintenanceLease.releaseTag ||
          candidate.cokaReleaseApproval?.grantId !== activeMaintenanceLease.grantId ||
          candidate.cokaReleaseApproval?.batch !== activeMaintenanceLease.batch ||
          candidate.cokaReleaseApproval?.fingerprint !== activeMaintenanceLease.fingerprint ||
          (activeMaintenanceLease.deviceId !== undefined && candidate.deviceId !== activeMaintenanceLease.deviceId) ||
          (activeMaintenanceLease.requestId !== undefined && candidate.requestId !== activeMaintenanceLease.requestId)
      )) return false;
      return ![...this.jobs.values()].some(other =>
        other.requestId !== candidate.requestId && (other.status === "queued" || other.status === "leased"));
    });
    if (!job) {
      return undefined;
    }
    const prevJob = cloneJob(job);
    job.authorizedSubjects = [...new Set(this.authorizedSubjects?.(job.subjectId) ?? [job.subjectId])];
    job.legacyOwner = job.workflowId ? this.legacyOwner?.(job.workflowId) : undefined;
    job.status = "leased";
    job.leasedAt = now;
    // Request budget plus bounded preparation/test/result-delivery reserve.
    const requestBudgetMs = (job.collaboration?.enabled && job.collaboration?.budgetSec)
      ? (job.collaboration.budgetSec + 300) * 1000
      : job.timeoutSec === undefined
        ? this.executionTimeoutMs
        : (job.timeoutSec + 300) * 1000;
    // Host approval remains authoritative when old broker jobs have aged out.
    const workflowReserveMs = job.workflowId && (job.workflowAction === "run" || job.workflowAction === "resume") && !job.collaboration
      ? (3600 + 300) * 1000 : 0;
    job.executionDeadline = now + Math.max(requestBudgetMs, workflowReserveMs);
    job.expiresAt = job.executionDeadline;
    try {
      this.persistSync();
    } catch (err) {
      this.jobs.set(job.requestId, prevJob);
      throw err;
    }
    return cloneJob(job);
  }

  complete(
    deviceId: string,
    requestId: string,
    status: Extract<AgentCoreJobStatus, "completed" | "failed" | "blocked" | "cancelled">,
    result: AgentCoreSafeResult,
    now = Date.now(),
  ): AgentCoreJob {
    this.touchDevice(deviceId, now);
    this.prune(now);
    const job = this.jobs.get(requestId);
    if (!job || job.deviceId !== deviceId) {
      throw new Error("Unknown AgentCore job");
    }
    if (job.status !== "queued" && job.status !== "leased") {
      if (job.status === status && resultsEqual(job.result, result)) {
        return cloneJob(job);
      }
      throw new Error(`AgentCore job is already ${job.status}`);
    }
    const prevJob = cloneJob(job);
    job.status = status;
    job.result = cloneResult(result);
    job.completedAt = now;
    try {
      this.persistSync();
    } catch (err) {
      this.jobs.set(requestId, prevJob);
      throw err;
    }
    if (
      job.task === "coka.release" &&
      job.cokaReleaseApproval?.action === "deploy" &&
      this.maintenanceLease &&
      this.maintenanceLease.releaseTag === job.cokaReleaseApproval.tag &&
      this.maintenanceLease.grantId === job.cokaReleaseApproval.grantId
    ) {
      this.maintenanceLease = undefined;
      try { this.persistMaintenanceLeaseSync(); } catch { /* best-effort cleanup */ }
    }
    if (job.task === "coka.release" && job.cokaReleaseApproval?.action === "deploy") {
      for (const notify of [...this.waiters]) notify();
    }
    for (const notify of [...(this.resultWaiters.get(requestId) ?? [])]) notify();
    return cloneJob(job);
  }

  requestNativeCancellation(requestId:string,subjectId:string): AgentCoreJob {
    const job=this.getForSubject(requestId,subjectId);
    if(!job || !job.nativeRequest)throw new Error('native request not owned by caller');
    if(!['queued','leased'].includes(job.status))return job;
    const current=this.jobs.get(requestId)!;const old=current.cancelRequested;
    current.cancelRequested=true;
    try{this.persistSync();}catch(error){current.cancelRequested=old;throw error;}
    return cloneJob(current);
  }

  cancelForSubject(requestId: string, subjectId: string, now = Date.now()): AgentCoreJob {
    const job = this.getForSubject(requestId, subjectId);
    if (!job) throw new Error("execution request not owned by caller");
    const current = this.jobs.get(requestId)!;
    if (current.status === "queued") {
      const prev = cloneJob(current);
      current.status = "cancelled";
      current.cancelRequested = true;
      current.completedAt = now;
      current.queuedExpiresAt = now;
      current.expiresAt = now + this.completedRetentionMs;
      current.result = { summary: "cancelled_by_caller", testsPassed: false };
      try {
        this.persistSync();
      } catch (error) {
        this.jobs.set(requestId, prev);
        throw error;
      }
      for (const notify of [...(this.resultWaiters.get(requestId) ?? [])]) notify();
      return cloneJob(current);
    }
    if (current.status === "leased") {
      const old = current.cancelRequested;
      current.cancelRequested = true;
      try {
        this.persistSync();
      } catch (error) {
        current.cancelRequested = old;
        throw error;
      }
      return cloneJob(current);
    }
    return cloneJob(current);
  }

  leaseDiagnostics(job: AgentCoreJob, now = Date.now()) {
    const device = this.devices.get(job.deviceId);
    const workerOnline = !!device && this.configuredDeviceIds.has(job.deviceId) && now - device.lastSeenAt <= this.deviceStaleMs;
    const uncertain = job.leasedAt !== undefined && (job.status === "expired" || (job.status === "leased" && !workerOnline));
    return {workerOnline, leaseState: job.status === "leased" ? (workerOnline ? "IN_PROGRESS" : "WORKER_OFFLINE_RECONCILE") :
      job.status === "expired" && job.leasedAt !== undefined ? "EXPIRED_RECONCILE" : job.status.toUpperCase(),
      uncertainExecution: uncertain, leaseDeadline: job.executionDeadline ?? null,
      recoveryAction: uncertain ? "INSPECT_DURABLE_RESULT_OR_CHECKPOINT_NEVER_REPLAY" : null};
  }

  /** Wait on the durable result, not a 50ms full broker prune/clone loop.
   * Re-check ownership and expiry on every notification and at most once
   * per second while pending. A completed job only wakes after persistence.
   */
  async waitForSubjectResult(requestId: string, subjectId: string, waitMs: number): Promise<AgentCoreJob> {
    const initial = this.getForSubject(requestId, subjectId);
    if (!initial) throw new Error("Unknown execution request");
    const pending = (job: AgentCoreJob) => job.status === "queued" || job.status === "leased";
    if (!pending(initial) || waitMs <= 0) return initial;
    const deadline = Date.now() + waitMs;
    return new Promise((resolve, reject) => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      const listeners = this.resultWaiters.get(requestId) ?? new Set<() => void>();
      const cleanup = () => {
        if (timer !== undefined) clearTimeout(timer);
        listeners.delete(check);
        if (listeners.size === 0) this.resultWaiters.delete(requestId);
      };
      const check = () => {
        if (timer !== undefined) clearTimeout(timer);
        try {
          const job = this.getForSubject(requestId, subjectId);
          if (!job) throw new Error("Unknown execution request");
          const remaining = deadline - Date.now();
          if (!pending(job) || remaining <= 0) {
            cleanup();
            resolve(job);
          } else {
            timer = setTimeout(check, Math.min(1000, remaining));
          }
        } catch (error) {
          cleanup();
          reject(error);
        }
      };
      listeners.add(check);
      this.resultWaiters.set(requestId, listeners);
      timer = setTimeout(check, Math.min(1000, waitMs));
    });
  }

  /** Startup-only/internal recovery of already persisted release job evidence. */
  releaseJobsForAudit():AgentCoreJob[] {
    return [...this.jobs.values()].filter(job=>job.task==="coka.release" && job.cokaReleaseApproval).map(cloneJob);
  }

  getForSubject(requestId: string, subjectId: string, now = Date.now()): AgentCoreJob | undefined {
    this.prune(now);
    const job = this.jobs.get(requestId);
    if (!job || (job.subjectId !== subjectId && !this.canAccessSubject?.(subjectId, job.subjectId))) {
      return undefined;
    }
    return cloneJob(job);
  }

  getForDevice(requestId: string, deviceId: string, now = Date.now()): AgentCoreJob | undefined {
    this.prune(now);
    const job = this.jobs.get(requestId);
    if (!job || job.deviceId !== deviceId) {
      return undefined;
    }
    return cloneJob(job);
  }

  prune(now = Date.now()): void {
    this.assertAvailable();
    if (this.maintenanceLease && this.maintenanceLease.expiresAt <= now) {
      this.maintenanceLease = undefined;
      try { this.persistMaintenanceLeaseSync(); } catch { /* best-effort expiry cleanup */ }
    }
    let previousJobs: Map<string, AgentCoreJob> | undefined;
    const snapshot = () => {
      if (!previousJobs) previousJobs = new Map([...this.jobs].map(([id, job]) => [id, cloneJob(job)]));
    };
    let modified = false;
    for (const job of this.jobs.values()) {
      if(job.principalApproval&&!job.cancelRequested&&["queued","leased"].includes(job.status)&&(!this.validatePrincipalApproval||!this.validatePrincipalApproval(cloneJob(job),now))){
        snapshot();
        job.cancelRequested=true;
        if(job.status==="queued"){job.status="cancelled";job.completedAt=now;}
        modified=true;
      }
      if (job.status === "queued" && job.expiresAt <= now) {
        snapshot();
        job.status = "expired";
        job.completedAt = now;
        modified = true;
      } else if (job.status === "leased") {
        const deadline = job.executionDeadline ?? job.expiresAt;
        if (deadline <= now) {
          snapshot();
          job.status = "expired";
          job.completedAt = now;
          modified = true;
        }
      }
      if (
        job.completedAt !== undefined &&
        now - job.completedAt > this.completedRetentionMs
      ) {
        // Never discard the only evidence if its bound archive fails to persist.
        try { this.beforeTerminalPrune?.(cloneJob(job)); }
        catch { console.warn("terminal approval receipt preservation failed"); continue; }
        snapshot();
        this.jobs.delete(job.requestId);
        modified = true;
      }
    }
    if (modified) {
      try {
        this.persistSync();
      } catch (error) {
        this.jobs.clear();
        for (const [id, job] of previousJobs!) this.jobs.set(id, job);
        throw error;
      }
    }
  }
}
