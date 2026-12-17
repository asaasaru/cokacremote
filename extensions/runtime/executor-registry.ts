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
import * as z from "zod/v4";

import { nativePathWithin, nativeAbsolutePath } from "./execution-core.js";
import type { AgentCoreDeviceRegistration } from "./agentcore-broker.js";
import type { BackendHealthRegistry, BackendId } from "./backend-health.js";
import type { Capability } from "./capability-policy.js";
import type { BackendCircuitBreaker } from "./circuit-breaker.js";

export const CANONICAL_WORK_CATEGORIES = [
  "file_ops",
  "code_dev",
  "command_script",
  "build_test_debug",
  "git_sync",
  "env_setup",
  "app_install_update",
  "service_ops",
  "docker_container_deploy",
  "database_ops",
  "api_mcp_integration",
  "browser_gui",
  "cross_os_mac_win",
  "gdrive_backup_restore",
  "docs_authoring",
  "automation_schedule",
  "project_feature_onboarding",
  "kcgp_dkcgp",
] as const;

export const HARD_DENIED_CAPABILITIES = [
  "real_trading",
  "secrets.read",
  "docker.socket",
  "browser.personal_profile",
  "host.unrestricted",
] as const;

export const HARD_EXCLUDED_AUTHORITY = [
  ...HARD_DENIED_CAPABILITIES,
  "self_enrollment",
  "policy_mutation",
] as const;

const EXECUTOR_ID_RE = /^[a-z0-9][a-z0-9_.-]{1,63}$/;
const WORK_TYPE_RE = /^[a-z0-9][a-z0-9_.-]{1,63}$/;
const FORBIDDEN_SECRET_KEY_RE = /^(?:password|passwd|secret|token|cookie|private_?key|access_?key)$/i;
const MAX_STATE_BYTES = 4 * 1024 * 1024;
const MAX_EXECUTORS = 128;
const MAX_REQUESTS = 256;
const MAX_AUDIT_ENTRIES = 100;

export const executorPlatformSchema = z.enum(["macos", "windows", "linux_container", "wsl"]);
export const executorBackendSchema = z.enum([
  "agentcore.native",
  "agentcore.antigravity",
  "coka_local",
  "remote_desktop",
  "tv_bridge",
]);
export const executorModeSchema = z.enum(["auto", "cpaa", "rdc", "local", "tvbridge"]);
export const allowedCapabilitySchema = z.enum([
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
]);

export const executorProjectScopeSchema = z
  .object({
    projectId: z.string().min(1).max(128),
    root: z.string().min(1).max(2048),
    kind: z.enum(["git", "directory", "wildcard"]).default("git"),
    allowedTasks: z.array(z.string().min(1).max(64)).min(1).max(32),
    autoAllowWithinRegisteredScope: z.boolean().default(true),
    requiresPlanOrOtpForMutation: z.boolean().default(false),
    allowedExecutables: z.array(z.string().regex(/^[A-Za-z0-9._+-]{1,64}$/)).max(128).optional(),
  })
  .strict();

export const executorRegistrationInputSchema = z
  .object({
    executorId: z.string().regex(EXECUTOR_ID_RE),
    label: z.string().min(1).max(160).optional(),
    deviceId: z.string().min(1).max(128),
    platform: executorPlatformSchema,
    backend: executorBackendSchema,
    mode: executorModeSchema.default("auto"),
    role: z.string().min(1).max(128).default("universal-host-executor"),
    purpose: z.string().min(1).max(128).default("UNIVERSAL_EXECUTION"),
    supportedWorkTypes: z.array(z.string().regex(WORK_TYPE_RE)).min(1).max(64),
    capabilities: z.array(allowedCapabilitySchema).min(1).max(16),
    excludedAuthority: z.array(z.string().min(1).max(64)).max(32).optional(),
    projectScopes: z.array(executorProjectScopeSchema).max(256).default([]),
    perReleaseHumanApprovalRequired: z.boolean().default(false),
    expiresAt: z.number().int().positive().nullable().optional(),
    rfm: z.string().regex(/^RFM[0-9]{10}$/).optional(),
  })
  .strict();

export type ExecutorProjectScope = z.infer<typeof executorProjectScopeSchema>;
export type ExecutorRegistrationInput = z.infer<typeof executorRegistrationInputSchema>;

export interface ExecutorAuditEntry {
  action: "register" | "update" | "add_scope" | "revoke" | "re_register" | "expire";
  at: number;
  actor: string;
  note?: string;
  roleSha256: string;
}

export interface RegisteredExecutorRecord {
  executorId: string;
  label: string;
  deviceId: string;
  platform: z.infer<typeof executorPlatformSchema>;
  backend: BackendId;
  mode: z.infer<typeof executorModeSchema>;
  role: string;
  roleSha256: string;
  purpose: string;
  supportedWorkTypes: string[];
  capabilities: Capability[];
  excludedAuthority: string[];
  projectScopes: ExecutorProjectScope[];
  registrationOwner: "operator";
  registrationGrantsUnrestrictedExecution: false;
  perReleaseHumanApprovalRequired: boolean;
  status: "active" | "revoked";
  registeredAt: number;
  updatedAt: number;
  expiresAt: number | null;
  revokedAt: number | null;
  revocationReason: string | null;
  revision: number;
  auditTrail: ExecutorAuditEntry[];
}

export interface RegisteredExecutorView extends Omit<RegisteredExecutorRecord, "status"> {
  status: "active" | "revoked" | "expired";
  effectiveStatus: "active" | "revoked" | "expired";
}

export interface EnrollmentRequestRecord {
  requestId: string;
  requestSha256: string;
  roleSha256: string;
  rfm?: string;
  requestedBySubject: string;
  createdAt: number;
  updatedAt: number;
  state: "OPERATOR_REVIEW_REQUIRED" | "APPROVED" | "REJECTED";
  spec: ExecutorRegistrationInput;
  operatorCommand: string;
}

interface PersistedExecutorRegistryState {
  version: 1;
  executors: Record<string, RegisteredExecutorRecord>;
  requests: Record<string, EnrollmentRequestRecord>;
}

export interface ExecutorEligibilityQuery {
  executorId?: string;
  backend?: BackendId;
  deviceId?: string;
  projectId: string;
  path?: string;
  capability: Capability;
  task: string;
  workType?: string;
}

export interface ExecutorEligibilityReport {
  decision:
    | "ELIGIBLE"
    | "UNSEEDED_LEGACY_COMPAT"
    | "EXECUTOR_NOT_FOUND"
    | "EXECUTOR_REVOKED"
    | "EXECUTOR_EXPIRED"
    | "CAPABILITY_OR_WORKTYPE_UNREGISTERED"
    | "PROJECT_SCOPE_UNREGISTERED"
    | "DEVICE_OFFLINE_PENDING";
  executor?: RegisteredExecutorView;
  matchedScope?: ExecutorProjectScope;
  liveConnected: boolean;
  missingWorkType?: string;
  missingCapability?: Capability;
  reason: string;
}

/** Read-only alignment report, not an eligibility decision or registration grant.
 * Explicit operator scopes are compared to the live worker's advertised project.
 * A wildcard scope is intentionally not interpreted as permission to enroll
 * every discovered path. No configuration or authority changes are performed.
 */
export function inspectNativeScopeAlignment(
  executor: RegisteredExecutorView,
  liveDevices: AgentCoreDeviceRegistration[],
) {
  const explicit = executor.projectScopes.filter(scope => scope.projectId !== "*");
  const workers = liveDevices.filter(d => d.deviceId === executor.deviceId &&
    d.platform === executor.platform && d.nativeDirect && d.backends.includes("agentcore.native"));
  const issues: Array<{projectId: string; approvedRoot: string; workerRoots: string[]; state: string;
    sameRootWorkerIds?: string[]}> = [];
  let aligned = 0;
  const registeredAliasRecommendations:Array<{projectId:string;canonicalProjectId:string;root:string}>=[];
  if (executor.backend !== "agentcore.native") return {state: "not_native", explicitCount: explicit.length};
  const advertised = workers.flatMap(d => d.projects);
  const exactRoot = (a: string, b: string) => nativePathWithin(a, b) && nativePathWithin(b, a);
  for (const scope of explicit) {
    const matching = advertised.filter(p => p.projectId === scope.projectId);
    const roots = [...new Set(matching.map(p => p.root))];
    const sameRootWorkerIds = [...new Set(advertised.filter(p => p.projectId !== scope.projectId &&
      p.kind === scope.kind && exactRoot(p.root, scope.root)).map(p => p.projectId))].sort();
    const kindMatches = matching.length > 0 && matching.every(p => p.kind === scope.kind);
    if (roots.length === 1 && exactRoot(roots[0]!, scope.root) && kindMatches) {
      aligned++;
    } else {
      // These are diagnostic candidates only. A different ID is not an
      // authorization alias, and a narrower/broader root is not an exact match.
      const equivalent = roots.length===0 ? sameRootWorkerIds.filter(id=>executor.projectScopes.some(s=>
        s.projectId===id && s.kind===scope.kind && exactRoot(s.root,scope.root) &&
        JSON.stringify([...s.allowedTasks].sort())===JSON.stringify([...scope.allowedTasks].sort()) &&
        s.autoAllowWithinRegisteredScope===scope.autoAllowWithinRegisteredScope &&
        s.requiresPlanOrOtpForMutation===scope.requiresPlanOrOtpForMutation)) : [];
      if(equivalent.length===1) registeredAliasRecommendations.push({projectId:scope.projectId,
        canonicalProjectId:equivalent[0]!,root:scope.root});
      const state = workers.length === 0 ? "worker_offline" :
        roots.length === 0 ? (sameRootWorkerIds.length ? "worker_alias_candidate" : "worker_project_missing") :
        roots.length > 1 ? "worker_project_ambiguous" :
        !exactRoot(roots[0]!, scope.root) ? "worker_root_mismatch" : "worker_kind_mismatch";
      issues.push({projectId: scope.projectId, approvedRoot: scope.root,
        workerRoots: roots.slice(0, 10), state,
        ...(sameRootWorkerIds.length ? {sameRootWorkerIds: sameRootWorkerIds.slice(0, 10)} : {})});
    }
  }
  return {state: explicit.length === 0 ? "no_explicit_scopes" : issues.length ? "needs_reconciliation" : "aligned",
    explicitCount: explicit.length, alignedCount: aligned, issueCount: issues.length,
    issues: issues.slice(0, 20), truncated: issues.length > 20,
    registeredAliasRecommendations, authorityChanged: false};
}

function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value) ?? "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalStringify).join(",")}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalStringify(v)}`).join(",")}}`;
}

function sha256Hex(value: unknown): string {
  return createHash("sha256").update(canonicalStringify(value)).digest("hex");
}

function checkNoForbiddenKeys(value: unknown): void {
  if (!value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) checkNoForbiddenKeys(item);
    return;
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_SECRET_KEY_RE.test(k)) {
      throw new Error(`Forbidden secret-like field in executor registry: ${k}`);
    }
    checkNoForbiddenKeys(v);
  }
}

function withinRoot(candidate: string, root: string): boolean {
  const norm = (s: string) => s.replace(/\\/g, "/").replace(/\/+$/, "");
  let v = norm(candidate);
  let r = norm(root);
  if (/^[A-Za-z]:/.test(r) || /^[A-Za-z]:/.test(v)) {
    v = v.toLowerCase();
    r = r.toLowerCase();
    return v === r || v.startsWith(`${r}/`);
  }
  const resolvedCandidate = path.resolve(candidate);
  const resolvedRoot = path.resolve(root);
  const rel = path.relative(resolvedRoot, resolvedCandidate);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

export function computeRoleSha256(input: {
  executorId: string;
  deviceId: string;
  platform: string;
  backend: string;
  mode: string;
  role: string;
  supportedWorkTypes: string[];
  capabilities: string[];
  excludedAuthority: string[];
}): string {
  return sha256Hex({
    executorId: input.executorId,
    deviceId: input.deviceId,
    platform: input.platform,
    backend: input.backend,
    mode: input.mode,
    role: input.role,
    supportedWorkTypes: [...new Set(input.supportedWorkTypes)].sort(),
    capabilities: [...new Set(input.capabilities)].sort(),
    excludedAuthority: [...new Set(input.excludedAuthority)].sort(),
  });
}

function assertNoHardDeniedCapabilities(capabilities: readonly string[]): void {
  for (const cap of capabilities) {
    if ((HARD_DENIED_CAPABILITIES as readonly string[]).includes(cap)) {
      throw new Error(`Hard-denied capability cannot be registered on any executor: ${cap}`);
    }
  }
}

export class ExecutorRegistry {
  private state: PersistedExecutorRegistryState;

  constructor(private readonly stateFilePath?: string) {
    this.state = this.load();
  }

  private emptyState(): PersistedExecutorRegistryState {
    return { version: 1, executors: Object.create(null), requests: Object.create(null) };
  }

  private load(): PersistedExecutorRegistryState {
    if (!this.stateFilePath) return this.emptyState();
    const dir = path.dirname(this.stateFilePath);
    if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) {
      throw new Error("Executor registry directory must not be a symbolic link");
    }
    if (!existsSync(this.stateFilePath)) return this.emptyState();
    const stats = lstatSync(this.stateFilePath);
    if (!stats.isFile() || stats.isSymbolicLink() || (stats.mode & 0o077) !== 0 || stats.size > MAX_STATE_BYTES) {
      throw new Error(`Unsafe executor registry file: ${this.stateFilePath}`);
    }
    const parsed = JSON.parse(readFileSync(this.stateFilePath, "utf8")) as PersistedExecutorRegistryState;
    if (!parsed || parsed.version !== 1 || typeof parsed.executors !== "object" || typeof parsed.requests !== "object") {
      throw new Error("Invalid executor registry state format");
    }
    checkNoForbiddenKeys(parsed);
    return parsed;
  }

  private save(): void {
    if (!this.stateFilePath) return;
    const dir = path.dirname(this.stateFilePath);
    if (existsSync(dir) && lstatSync(dir).isSymbolicLink()) {
      throw new Error("Executor registry directory must not be a symbolic link");
    }
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (existsSync(this.stateFilePath)) {
      const stats = lstatSync(this.stateFilePath);
      if (!stats.isFile() || stats.isSymbolicLink() || (stats.mode & 0o077) !== 0) {
        throw new Error(`Unsafe executor registry target: ${this.stateFilePath}`);
      }
    }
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

  static effectiveStatus(record: Pick<RegisteredExecutorRecord, "status" | "expiresAt">, now = Date.now()): "active" | "revoked" | "expired" {
    if (record.status === "revoked") return "revoked";
    if (record.expiresAt !== null && record.expiresAt <= now) return "expired";
    return "active";
  }

  private toView(record: RegisteredExecutorRecord, now = Date.now()): RegisteredExecutorView {
    const effective = ExecutorRegistry.effectiveStatus(record, now);
    return {
      ...structuredClone(record),
      status: effective,
      effectiveStatus: effective,
    };
  }

  hasAnyExecutors(): boolean {
    return Object.keys(this.state.executors).length > 0;
  }

  listExecutors(now = Date.now()): RegisteredExecutorView[] {
    return Object.values(this.state.executors)
      .map((rec) => this.toView(rec, now))
      .sort((a, b) => a.executorId.localeCompare(b.executorId));
  }

  getExecutor(executorId: string, now = Date.now()): RegisteredExecutorView | undefined {
    const rec = this.state.executors[executorId];
    return rec ? this.toView(rec, now) : undefined;
  }

  listEnrollmentRequests(): EnrollmentRequestRecord[] {
    return Object.values(this.state.requests)
      .map((r) => structuredClone(r))
      .sort((a, b) => b.updatedAt - a.updatedAt);
  }

  getEnrollmentRequest(requestId: string): EnrollmentRequestRecord | undefined {
    const rec = this.state.requests[requestId];
    return rec ? structuredClone(rec) : undefined;
  }

  registerByOperator(rawInput: unknown, actor = "operator", now = Date.now()): RegisteredExecutorView {
    checkNoForbiddenKeys(rawInput);
    const input = executorRegistrationInputSchema.parse(rawInput);
    assertNoHardDeniedCapabilities(input.capabilities);
    const existing = this.state.executors[input.executorId];
    if (!existing && Object.keys(this.state.executors).length >= MAX_EXECUTORS) {
      throw new Error("Executor registry capacity exceeded");
    }
    const excludedAuthority = [...new Set([...HARD_EXCLUDED_AUTHORITY, ...(input.excludedAuthority ?? [])])].sort();
    const supportedWorkTypes = [...new Set(input.supportedWorkTypes)].sort();
    const capabilities = [...new Set(input.capabilities)].sort() as Capability[];
    const roleSha256 = computeRoleSha256({
      executorId: input.executorId,
      deviceId: input.deviceId,
      platform: input.platform,
      backend: input.backend,
      mode: input.mode,
      role: input.role,
      supportedWorkTypes,
      capabilities,
      excludedAuthority,
    });
    const action: ExecutorAuditEntry["action"] = existing
      ? existing.status === "revoked"
        ? "re_register"
        : "update"
      : "register";
    const auditTrail: ExecutorAuditEntry[] = [
      ...(existing?.auditTrail ?? []).slice(-(MAX_AUDIT_ENTRIES - 1)),
      { action, at: now, actor, roleSha256 },
    ];
    const record: RegisteredExecutorRecord = {
      executorId: input.executorId,
      label: input.label ?? existing?.label ?? input.executorId,
      deviceId: input.deviceId,
      platform: input.platform,
      backend: input.backend,
      mode: input.mode,
      role: input.role,
      roleSha256,
      purpose: input.purpose,
      supportedWorkTypes,
      capabilities,
      excludedAuthority,
      projectScopes: input.projectScopes.length > 0 ? structuredClone(input.projectScopes) : existing?.projectScopes ?? [],
      registrationOwner: "operator",
      registrationGrantsUnrestrictedExecution: false,
      perReleaseHumanApprovalRequired: input.perReleaseHumanApprovalRequired,
      status: "active",
      registeredAt: existing?.registeredAt ?? now,
      updatedAt: now,
      expiresAt: input.expiresAt !== undefined ? input.expiresAt : existing?.expiresAt ?? null,
      revokedAt: null,
      revocationReason: null,
      revision: (existing?.revision ?? 0) + 1,
      auditTrail,
    };
    this.state.executors[record.executorId] = record;
    this.save();
    return this.toView(record, now);
  }

  updateCapabilitiesByOperator(
    executorId: string,
    patch: {
      supportedWorkTypes?: string[];
      capabilities?: string[];
      addWorkTypes?: string[];
      addCapabilities?: string[];
      role?: string;
      purpose?: string;
      expiresAt?: number | null;
    },
    actor = "operator",
    now = Date.now(),
  ): RegisteredExecutorView {
    const existing = this.state.executors[executorId];
    if (!existing) throw new Error(`Unknown executor: ${executorId}`);
    if (existing.status === "revoked") {
      throw new Error(`Revoked executor ${executorId} must be re-registered by operator first`);
    }
    const nextWorkTypes = patch.supportedWorkTypes
      ? patch.supportedWorkTypes
      : [...existing.supportedWorkTypes, ...(patch.addWorkTypes ?? [])];
    const nextCaps = patch.capabilities
      ? patch.capabilities
      : [...existing.capabilities, ...(patch.addCapabilities ?? [])];
    assertNoHardDeniedCapabilities(nextCaps);
    return this.registerByOperator(
      {
        executorId: existing.executorId,
        label: existing.label,
        deviceId: existing.deviceId,
        platform: existing.platform,
        backend: existing.backend,
        mode: existing.mode,
        role: patch.role ?? existing.role,
        purpose: patch.purpose ?? existing.purpose,
        supportedWorkTypes: z.array(z.string().regex(WORK_TYPE_RE)).min(1).parse([...new Set(nextWorkTypes)]),
        capabilities: z.array(allowedCapabilitySchema).min(1).parse([...new Set(nextCaps)]),
        excludedAuthority: existing.excludedAuthority,
        projectScopes: existing.projectScopes,
        perReleaseHumanApprovalRequired: existing.perReleaseHumanApprovalRequired,
        expiresAt: patch.expiresAt !== undefined ? patch.expiresAt : existing.expiresAt,
      },
      actor,
      now,
    );
  }

  upsertProjectScopeByOperator(
    executorId: string,
    rawScope: unknown,
    actor = "operator",
    now = Date.now(),
  ): RegisteredExecutorView {
    const existing = this.state.executors[executorId];
    if (!existing) throw new Error(`Unknown executor: ${executorId}`);
    if (existing.status === "revoked") {
      throw new Error(`Revoked executor ${executorId} cannot accept new project scopes before re-registration`);
    }
    const scope = executorProjectScopeSchema.parse(rawScope);
    const nextScopes = existing.projectScopes.filter((s) => s.projectId !== scope.projectId);
    nextScopes.push(scope);
    const auditTrail: ExecutorAuditEntry[] = [
      ...existing.auditTrail.slice(-(MAX_AUDIT_ENTRIES - 1)),
      { action: "add_scope", at: now, actor, note: scope.projectId, roleSha256: existing.roleSha256 },
    ];
    const updated: RegisteredExecutorRecord = {
      ...existing,
      projectScopes: nextScopes,
      updatedAt: now,
      revision: existing.revision + 1,
      auditTrail,
    };
    this.state.executors[executorId] = updated;
    this.save();
    return this.toView(updated, now);
  }

  revokeByOperator(executorId: string, reason: string, actor = "operator", now = Date.now()): RegisteredExecutorView {
    const existing = this.state.executors[executorId];
    if (!existing) throw new Error(`Unknown executor: ${executorId}`);
    const cleanReason = (reason || "operator_revoked").trim().slice(0, 500);
    const auditTrail: ExecutorAuditEntry[] = [
      ...existing.auditTrail.slice(-(MAX_AUDIT_ENTRIES - 1)),
      { action: "revoke", at: now, actor, note: cleanReason, roleSha256: existing.roleSha256 },
    ];
    const updated: RegisteredExecutorRecord = {
      ...existing,
      status: "revoked",
      revokedAt: now,
      revocationReason: cleanReason,
      updatedAt: now,
      revision: existing.revision + 1,
      auditTrail,
    };
    this.state.executors[executorId] = updated;
    this.save();
    return this.toView(updated, now);
  }

  submitEnrollmentRequest(
    subjectId: string,
    rawSpec: unknown,
    now = Date.now(),
  ): {
    decision: "ALREADY_ENROLLED" | "OPERATOR_REVIEW_REQUIRED";
    executor?: RegisteredExecutorView;
    enrollmentRequest?: EnrollmentRequestRecord;
    operatorCommand: string;
  } {
    checkNoForbiddenKeys(rawSpec);
    const spec = executorRegistrationInputSchema.parse(rawSpec);
    assertNoHardDeniedCapabilities(spec.capabilities);
    const excludedAuthority = [...new Set([...HARD_EXCLUDED_AUTHORITY, ...(spec.excludedAuthority ?? [])])].sort();
    const roleSha256 = computeRoleSha256({
      executorId: spec.executorId,
      deviceId: spec.deviceId,
      platform: spec.platform,
      backend: spec.backend,
      mode: spec.mode,
      role: spec.role,
      supportedWorkTypes: spec.supportedWorkTypes,
      capabilities: spec.capabilities,
      excludedAuthority,
    });

    const existingActive = this.getExecutor(spec.executorId, now);
    // A role hash intentionally excludes scope and lifetime. Compare the
    // requested effective contract too; changes need the existing operator review.
    const scopeContract = (scopes: ExecutorProjectScope[]) => scopes.map(scope => canonicalStringify({
      ...scope, allowedTasks: [...new Set(scope.allowedTasks)].sort(),
      ...(scope.allowedExecutables ? {allowedExecutables: [...new Set(scope.allowedExecutables)].sort()} : {}),
    })).sort();
    if (existingActive && existingActive.effectiveStatus === "active" &&
        existingActive.roleSha256 === roleSha256 &&
        existingActive.purpose === spec.purpose &&
        existingActive.perReleaseHumanApprovalRequired === spec.perReleaseHumanApprovalRequired &&
        (spec.label === undefined || spec.label === existingActive.label) &&
        (spec.expiresAt === undefined || spec.expiresAt === existingActive.expiresAt) &&
        (spec.projectScopes.length === 0 ||
          canonicalStringify(scopeContract(spec.projectScopes)) === canonicalStringify(scopeContract(existingActive.projectScopes)))) {
      return {
        decision: "ALREADY_ENROLLED",
        executor: existingActive,
        operatorCommand: `python3 -B scripts/coka_executor_admin.py status --executor-id ${spec.executorId}`,
      };
    }

    const requestSha256 = sha256Hex({ requestedBySubject: subjectId, roleSha256, spec });
    const existingPending = Object.values(this.state.requests).find(
      (r) => r.requestSha256 === requestSha256 && r.state === "OPERATOR_REVIEW_REQUIRED",
    );
    if (existingPending) {
      return {
        decision: "OPERATOR_REVIEW_REQUIRED",
        enrollmentRequest: structuredClone(existingPending),
        operatorCommand: existingPending.operatorCommand,
      };
    }

    if (Object.keys(this.state.requests).length >= MAX_REQUESTS) {
      const oldest = Object.values(this.state.requests).sort((a, b) => a.updatedAt - b.updatedAt)[0];
      if (oldest) delete this.state.requests[oldest.requestId];
    }

    const requestId = randomUUID();
    const operatorCommand = `python3 -B scripts/coka_executor_admin.py register --executor-id ${spec.executorId} --device-id ${spec.deviceId} --platform ${spec.platform} --backend ${spec.backend} --mode ${spec.mode} --role ${spec.role}`;
    const record: EnrollmentRequestRecord = {
      requestId,
      requestSha256,
      roleSha256,
      ...(spec.rfm ? { rfm: spec.rfm } : {}),
      requestedBySubject: subjectId,
      createdAt: now,
      updatedAt: now,
      state: "OPERATOR_REVIEW_REQUIRED",
      spec,
      operatorCommand,
    };
    this.state.requests[requestId] = record;
    this.save();
    return {
      decision: "OPERATOR_REVIEW_REQUIRED",
      enrollmentRequest: structuredClone(record),
      operatorCommand,
    };
  }

  approveRequestByOperator(requestId: string, actor = "operator", now = Date.now()): RegisteredExecutorView {
    const req = this.state.requests[requestId];
    if (!req) throw new Error(`Unknown enrollment request: ${requestId}`);
    if (req.state !== "OPERATOR_REVIEW_REQUIRED") throw new Error("Enrollment request already decided");
    const enrolled = this.registerByOperator(req.spec, actor, now);
    req.state = "APPROVED";
    req.updatedAt = now;
    this.save();
    return enrolled;
  }

  rejectRequestByOperator(requestId: string, now = Date.now()): void {
    const req = this.state.requests[requestId];
    if (!req || req.state !== "OPERATOR_REVIEW_REQUIRED") throw new Error("Enrollment request unavailable");
    req.state = "REJECTED";
    req.updatedAt = now;
    this.save();
  }

  bootstrapDefaults(actor = "operator-bootstrap", now = Date.now()): RegisteredExecutorView[] {
    const macUniversalWorkTypes = [
      "file_ops",
      "code_dev",
      "command_script",
      "build_test_debug",
      "git_sync",
      "env_setup",
      "app_install_update",
      "service_ops",
      "database_ops",
      "api_mcp_integration",
      "gdrive_backup_restore",
      "docs_authoring",
      "automation_schedule",
      "project_feature_onboarding",
      "kcgp_dkcgp",
    ];
    const defaults: ExecutorRegistrationInput[] = [
      {
        executorId: "exec-mac-native",
        label: "Mac mini Native Executor",
        deviceId: "vicMac.local",
        platform: "macos",
        backend: "agentcore.native",
        mode: "auto",
        role: "universal-host-executor",
        purpose: "UNIVERSAL_EXECUTION",
        supportedWorkTypes: macUniversalWorkTypes,
        capabilities: ["host.read", "host.write", "host.exec", "package.install"],
        projectScopes: [
          {
            projectId: "*",
            root: "/Users/vicmac/DevMac",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec", "project.build", "project.deploy", "agentcore.canary"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
          {
            projectId: "*",
            root: "/Users/vicmac/Downloads",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
          {
            projectId: "*",
            root: "/Users/vicmac/Desktop",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
          {
            projectId: "*",
            root: "/Users/vicmac/Documents",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
      {
        executorId: "exec-mac-cpaa-agy",
        label: "Mac mini CPAA/AGY Delegated Executor",
        deviceId: "vicMac.local",
        platform: "macos",
        backend: "agentcore.antigravity",
        mode: "cpaa",
        role: "cpaa-delegated-executor",
        purpose: "UNIVERSAL_EXECUTION",
        supportedWorkTypes: [
          "code_dev",
          "build_test_debug",
          "git_sync",
          "docs_authoring",
          "cross_os_mac_win",
          "project_feature_onboarding",
          "kcgp_dkcgp",
        ],
        capabilities: ["host.read", "host.write", "host.exec"],
        projectScopes: [
          {
            projectId: "*",
            root: "/Users/vicmac/DevMac",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec", "project.build", "project.deploy", "agentcore.canary"],
            autoAllowWithinRegisteredScope: false,
            requiresPlanOrOtpForMutation: true,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
      {
        executorId: "exec-win-native",
        label: "Windows On-Demand Native Executor",
        deviceId: "m",
        platform: "windows",
        backend: "agentcore.native",
        mode: "auto",
        role: "universal-host-executor",
        purpose: "UNIVERSAL_EXECUTION",
        supportedWorkTypes: [
          "file_ops",
          "code_dev",
          "command_script",
          "build_test_debug",
          "git_sync",
          "cross_os_mac_win",
          "gdrive_backup_restore",
          "docs_authoring",
        ],
        capabilities: ["host.read", "host.write", "host.exec"],
        projectScopes: [
          {
            projectId: "*",
            root: "F:\\DevF",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec", "project.build", "project.deploy", "agentcore.canary"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
      {
        executorId: "exec-win-cpaa-agy",
        label: "Windows On-Demand CPAA/AGY Executor",
        deviceId: "m",
        platform: "windows",
        backend: "agentcore.antigravity",
        mode: "cpaa",
        role: "cpaa-delegated-executor",
        purpose: "UNIVERSAL_EXECUTION",
        supportedWorkTypes: ["code_dev", "build_test_debug", "cross_os_mac_win", "docs_authoring", "kcgp_dkcgp"],
        capabilities: ["host.read", "host.write", "host.exec"],
        projectScopes: [
          {
            projectId: "*",
            root: "F:\\DevF",
            kind: "wildcard",
            allowedTasks: ["project.read", "project.write", "project.test", "project.exec", "project.build", "project.deploy"],
            autoAllowWithinRegisteredScope: false,
            requiresPlanOrOtpForMutation: true,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
      {
        executorId: "exec-sandbox-local",
        label: "Coka Isolated Sandbox Executor",
        deviceId: "coka_local",
        platform: "linux_container",
        backend: "coka_local",
        mode: "local",
        role: "isolated-sandbox-executor",
        purpose: "UNIVERSAL_EXECUTION",
        supportedWorkTypes: ["file_ops", "code_dev", "command_script", "build_test_debug", "api_mcp_integration"],
        capabilities: ["workspace.read", "workspace.write", "workspace.exec"],
        projectScopes: [
          {
            projectId: "*",
            root: "/work/sandbox",
            kind: "directory",
            allowedTasks: ["coka.sandbox", "project.read", "project.write", "project.test", "project.exec"],
            autoAllowWithinRegisteredScope: true,
            requiresPlanOrOtpForMutation: false,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
      {
        executorId: "exec-rdc-fallback",
        label: "Last-Resort GUI & Repair RDC Executor",
        deviceId: "vicMac.local",
        platform: "macos",
        backend: "remote_desktop",
        mode: "rdc",
        role: "last-resort-gui-repair-executor",
        purpose: "GUI_AND_REPAIR_FALLBACK",
        supportedWorkTypes: ["browser_gui", "app_install_update", "cross_os_mac_win"],
        capabilities: ["host.read", "host.write", "host.exec"],
        projectScopes: [
          {
            projectId: "*",
            root: "/Users/vicmac/DevMac",
            kind: "wildcard",
            allowedTasks: ["agentcore.repair", "tradingview.gui"],
            autoAllowWithinRegisteredScope: false,
            requiresPlanOrOtpForMutation: true,
          },
        ],
        perReleaseHumanApprovalRequired: false,
      },
    ];
    return defaults.map((entry) => this.registerByOperator(entry, actor, now));
  }

  /**
   * Prevent split-brain where only a single specialized executor (e.g. exec-mac-cdh-release)
   * is enrolled on the server, AND ensure canonical default projectScopes (such as
   * Downloads/Desktop/Documents) are merged into existing default executors without
   * overwriting operator-enrolled custom scopes or specialized release executors.
   */
  ensureMissingDefaults(actor = "operator-auto-seed", now = Date.now()): RegisteredExecutorView[] {
    const existingIds = new Set(Object.keys(this.state.executors));
    const seeded: RegisteredExecutorView[] = [];
    const saved = structuredClone(this.state.executors);
    // Build canonical defaults in an isolated in-memory registry. The prior
    // bootstrapDefaults() persisted replacements before restoring saved records;
    // when nothing new was added it never saved the restored state at all.
    // Never write an intermediate registry which loses operator scopes/revocations.
    const canonical = new ExecutorRegistry();
    const defaults = canonical.bootstrapDefaults(actor, now);
    if (existingIds.size + defaults.filter(def => !existingIds.has(def.executorId)).length > MAX_EXECUTORS) {
      throw new Error("Executor registry capacity exceeded");
    }
    let mutated = false;
    for (const [id, rec] of Object.entries(saved)) {
      const defRec = canonical.state.executors[id];
      if (defRec) {
        // Merge any newly added canonical default projectScopes into existing default executor
        const existingScopeKeys = new Set(rec.projectScopes.map((s) => `${s.projectId}::${s.root}`));
        for (const defScope of defRec.projectScopes) {
          const key = `${defScope.projectId}::${defScope.root}`;
          if (!existingScopeKeys.has(key)) {
            rec.projectScopes.push(structuredClone(defScope));
            existingScopeKeys.add(key);
            rec.updatedAt = now;
            rec.revision += 1;
            mutated = true;
          }
        }
      }
    }
    for (const def of defaults) {
      if (!existingIds.has(def.executorId)) {
        saved[def.executorId] = structuredClone(canonical.state.executors[def.executorId]!);
        seeded.push(def);
        mutated = true;
      }
    }
    if (mutated) {
      const prior = this.state.executors;
      this.state.executors = saved;
      try {
        this.save();
      } catch (error) {
        this.state.executors = prior;
        throw error;
      }
    }
    return seeded;
  }

  evaluateEligibility(
    query: ExecutorEligibilityQuery,
    liveDevices: AgentCoreDeviceRegistration[],
    health: BackendHealthRegistry,
    _circuits: BackendCircuitBreaker,
    now = Date.now(),
  ): ExecutorEligibilityReport {
    if ((HARD_DENIED_CAPABILITIES as readonly string[]).includes(query.capability)) {
      return {
        decision: "CAPABILITY_OR_WORKTYPE_UNREGISTERED",
        liveConnected: false,
        missingCapability: query.capability,
        reason: `Capability ${query.capability} is hard-denied and excluded from all executors.`,
      };
    }
    if (!this.hasAnyExecutors() && !query.executorId) {
      return {
        decision: "UNSEEDED_LEGACY_COMPAT",
        liveConnected: liveDevices.length > 0,
        reason: "Executor registry is unseeded; preserving existing AgentCore & policy routing.",
      };
    }

    const isCokaReleaseTask = query.task === "coka.release" || query.task === "coka.deploy" || query.task === "coka.build";
    const isWinPath = Boolean(query.path && /^[A-Za-z]:[\\/]/.test(query.path));
    const isPosixPath = Boolean(query.path && query.path.startsWith("/"));

    const rawCandidates = query.executorId
      ? [this.getExecutor(query.executorId, now)].filter((x): x is RegisteredExecutorView => Boolean(x))
      : this.listExecutors(now).filter(
          (e) =>
            (!query.backend || e.backend === query.backend) &&
            (!query.deviceId || e.deviceId === query.deviceId) &&
            (isCokaReleaseTask || e.purpose !== "COKA_DEPLOYMENT"),
        );

    const scoreCandidate = (e: RegisteredExecutorView): number => {
      let score = 0;
      if (isCokaReleaseTask && e.purpose === "COKA_DEPLOYMENT") score += 100;
      if (!isCokaReleaseTask && e.purpose === "UNIVERSAL_EXECUTION") score += 50;
      if (e.backend === "agentcore.native") score += 20;
      if (isWinPath && e.platform === "windows") score += 40;
      if (isPosixPath && e.platform !== "windows") score += 40;
      if (e.projectScopes.some((s) => s.projectId === query.projectId)) score += 15;
      if (e.projectScopes.some((s) => s.autoAllowWithinRegisteredScope)) score += 10;
      return score;
    };
    const candidates = [...rawCandidates].sort((a, b) => scoreCandidate(b) - scoreCandidate(a));

    if (candidates.length === 0) {
      return {
        decision: "EXECUTOR_NOT_FOUND",
        liveConnected: false,
        reason: query.executorId
          ? `Executor ${query.executorId} is not registered.`
          : `No registered executor matches backend=${query.backend ?? "any"} device=${query.deviceId ?? "any"}.`,
      };
    }

    let sawRevoked: RegisteredExecutorView | undefined;
    let sawExpired: RegisteredExecutorView | undefined;
    let sawMissingCap: RegisteredExecutorView | undefined;
    let sawMissingScope: RegisteredExecutorView | undefined;
    let sawOffline: { exec: RegisteredExecutorView; scope?: ExecutorProjectScope; reason?: string } | undefined;

    for (const exec of candidates) {
      if (exec.effectiveStatus === "revoked") {
        sawRevoked = exec;
        continue;
      }
      if (exec.effectiveStatus === "expired") {
        sawExpired = exec;
        continue;
      }
      if (!exec.capabilities.includes(query.capability)) {
        sawMissingCap = exec;
        continue;
      }
      if (query.workType && !exec.supportedWorkTypes.includes(query.workType)) {
        sawMissingCap = exec;
        continue;
      }
      if ((query.backend && exec.backend !== query.backend) || (query.deviceId && exec.deviceId !== query.deviceId) || (!isCokaReleaseTask && exec.purpose === "COKA_DEPLOYMENT")) {
        sawMissingScope = exec;
        continue;
      }
      const matchingScopes = exec.projectScopes.filter((scope) => {
        const projectMatch = scope.projectId === "*" || scope.projectId === query.projectId;
        const taskMatch = scope.allowedTasks.includes(query.task);
        const pathMatch = !query.path || (exec.backend === "agentcore.native" ? nativePathWithin(query.path, scope.root) : withinRoot(query.path, scope.root));
        return projectMatch && taskMatch && pathMatch;
      });
      // Prefer exact projectId match, then longest root prefix match
      matchingScopes.sort((a, b) => {
        const aExact = a.projectId === query.projectId ? 1 : 0;
        const bExact = b.projectId === query.projectId ? 1 : 0;
        if (aExact !== bExact) return bExact - aExact;
        return b.root.length - a.root.length;
      });
      const observedScope = exec.backend === "agentcore.native" ? matchingScopes.find(scope =>
        liveDevices.some(d => d.deviceId === exec.deviceId && d.nativeDirect && d.projects.some(p =>
          (p.projectId === query.projectId || (query.projectId === "*" && p.kind === "directory" && Boolean(query.path && nativeAbsolutePath(query.path)))) &&
          nativePathWithin(p.root, scope.root) && (!query.path || nativePathWithin(query.path, p.root))))) : undefined;
      const matchedScope = observedScope ?? matchingScopes[0];
      if (!matchedScope && exec.projectScopes.length > 0) {
        sawMissingScope = exec;
        continue;
      }

      const liveConnected =
        exec.backend === "coka_local"
          ? health.get("coka_local").status === "HEALTHY"
          : exec.backend === "remote_desktop"
            ? health.get("remote_desktop").status === "HEALTHY"
            : liveDevices.some(
                (d) =>
                  d.deviceId === exec.deviceId &&
                  d.backends.includes(exec.backend as "agentcore.native" | "agentcore.antigravity") &&
                  (exec.backend === "agentcore.native"
                    ? d.nativeDirect && d.projects.some((p) => {
                        const exact = p.projectId === query.projectId;
                        const discovery = query.projectId === "*" && p.kind === "directory" && Boolean(query.path && nativeAbsolutePath(query.path));
                        return (exact || discovery) && (matchedScope ? nativePathWithin(p.root, matchedScope.root) : exec.projectScopes.length === 0 && exact) && (!query.path || nativePathWithin(query.path, p.root));
                      })
                    : (exec.projectScopes.some((s) => s.projectId === "*") || d.projects.some((p) => p.projectId === query.projectId))),
              );

      if (!liveConnected && exec.backend.startsWith("agentcore.")) {
        // Diagnose a live worker advertising a broader root than its approved
        // executor scope. Keep the original deny outcome; never widen either root.
        const broadRoot = matchedScope && exec.backend === "agentcore.native"
          ? liveDevices.filter(d => d.deviceId === exec.deviceId && d.nativeDirect && d.backends.includes("agentcore.native"))
              .flatMap(d => d.projects)
              .find(p => p.projectId === query.projectId &&
                nativePathWithin(matchedScope.root, p.root) &&
                !nativePathWithin(p.root, matchedScope.root))
          : undefined;
        const reason = broadRoot && matchedScope
          ? "WORKER_PROJECT_ROOT_MISMATCH: live worker project " + query.projectId +
            " advertises " + broadRoot.root + "; approved executor root is " + matchedScope.root +
            ". Align the worker project with the approved narrow root through operator registration; do not expand access to the parent."
          : undefined;
        if (!sawOffline || (reason && !sawOffline.reason)) sawOffline = { exec, scope: matchedScope, reason };
        continue;
      }

      return {
        decision: "ELIGIBLE",
        executor: exec,
        matchedScope,
        liveConnected,
        reason: `Executor ${exec.executorId} (${exec.role}) is active and eligible.`,
      };
    }

    if (sawOffline) {
      return {
        decision: "DEVICE_OFFLINE_PENDING",
        executor: sawOffline.exec,
        matchedScope: sawOffline.scope,
        liveConnected: false,
        reason: sawOffline.reason ?? `Registered executor ${sawOffline.exec.executorId} (${sawOffline.exec.deviceId}) is currently offline or missing project ${query.projectId} on live worker.`,
      };
    }

    if (sawRevoked) {
      return {
        decision: "EXECUTOR_REVOKED",
        executor: sawRevoked,
        liveConnected: false,
        reason: `Executor ${sawRevoked.executorId} is revoked: ${sawRevoked.revocationReason ?? "operator_revoked"}.`,
      };
    }
    if (sawExpired) {
      return {
        decision: "EXECUTOR_EXPIRED",
        executor: sawExpired,
        liveConnected: false,
        reason: `Executor ${sawExpired.executorId} registration expired at ${new Date(sawExpired.expiresAt!).toISOString()}.`,
      };
    }
    if (sawMissingCap) {
      return {
        decision: "CAPABILITY_OR_WORKTYPE_UNREGISTERED",
        executor: sawMissingCap,
        liveConnected: false,
        missingCapability: sawMissingCap.capabilities.includes(query.capability) ? undefined : query.capability,
        missingWorkType:
          query.workType && !sawMissingCap.supportedWorkTypes.includes(query.workType) ? query.workType : undefined,
        reason: `Executor ${sawMissingCap.executorId} lacks required capability (${query.capability}) or workType (${query.workType ?? "unspecified"}).`,
      };
    }
    return {
      decision: "PROJECT_SCOPE_UNREGISTERED",
      executor: sawMissingScope,
      liveConnected: false,
      reason: `Project ${query.projectId} or task ${query.task} is outside registered scopes on ${sawMissingScope?.executorId ?? "executor"}.`,
    };
  }
}
