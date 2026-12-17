import path from "node:path";
import { createHash } from "node:crypto";
import { enforcePrincipalPolicy, principalPolicyForSubject } from "./principal-policy.js";

export type ProviderLabel = "chatgpt" | "claude" | "codex" | "hermes" | string;

export type Capability =
  | "workspace.read"
  | "workspace.write"
  | "workspace.exec"
  | "host.read"
  | "host.write"
  | "host.exec"
  | "tradingview.app"
  | "tradingview.cdp"
  | "loopback.http"
  | "package.install"
  | "destructive.fs"
  | "real_trading"
  | "secrets.read"
  | "docker.socket"
  | "browser.personal_profile"
  | "host.unrestricted";

export interface CommandSpec {
  executable: string;
  args?: string[];
}

export interface TaskApprovalScope {
  capabilities: Capability[];
  paths: string[];
  commandSpecs?: CommandSpec[];
  networkTargets?: string[];
  tasks?: string[];
}

/** Server-derived identity for a single pinned Native execution target. */
export interface NativeExecutionBinding {
  deviceId:string;
  projectRoot:string;
  executable:string;
  executableSha256:string;
  workerReleaseId:string;
  workerManifestDigest:string;
  serverPolicyDigest:string;
}

export function validNativeExecutionBinding(value:unknown): value is NativeExecutionBinding {
  if (!value || typeof value!=="object" || Array.isArray(value)) return false;
  const b=value as Record<string,unknown>;
  const fields=["deviceId","projectRoot","executable","executableSha256","workerReleaseId","workerManifestDigest","serverPolicyDigest"];
  if (Object.keys(b).length!==fields.length || fields.some(k=>typeof b[k]!=="string")) return false;
  const root=b.projectRoot as string;
  return /^[A-Za-z0-9._:-]{1,128}$/.test(b.deviceId as string)
    && root.length<=2048 && (root.startsWith("/") || /^[A-Za-z]:[\\/]/.test(root))
    && !/[\u0000-\u001f]/.test(root) && !root.split(/[\\/]/).includes("..")
    && /^[A-Za-z0-9._+-]{1,64}$/.test(b.executable as string)
    && /^[A-Za-z0-9._-]{1,128}$/.test(b.workerReleaseId as string)
    && [b.executableSha256,b.workerManifestDigest,b.serverPolicyDigest].every(v=>/^[a-f0-9]{64}$/.test(v as string));
}

function canonicalNativeBinding(binding:NativeExecutionBinding) {
  return {deviceId:binding.deviceId,projectRoot:binding.projectRoot,executable:binding.executable,
    executableSha256:binding.executableSha256,workerReleaseId:binding.workerReleaseId,
    workerManifestDigest:binding.workerManifestDigest,serverPolicyDigest:binding.serverPolicyDigest};
}

export interface CapabilityRequest {
  capability: Capability;
  subjectId: string;
  providerLabel?: ProviderLabel;
  projectId: string;
  profileId?: string;
  path?: string;
  command?: CommandSpec;
  networkTarget?: string;
  resource?: string;
  reason?: string;
  /** Human-facing display fields. Callers may supply them; the broker
   * derives any missing value at admission so an approval request is
   * never presented as a bare numeric ID. */
  title?: string;
  summary?: string;
  requesterLabel?: string;
  task?: string;
  workflowId?: string;
  /** Set by the execution tool only for verified CPAA workflow stages. */
  workflowRootScope?: boolean;
  planId?: string;
  planSha256?: string;
  writeTargets?: string[];
  maxUses?: number;
  taskScope?: TaskApprovalScope;
  nativeBinding?: NativeExecutionBinding;
}

export interface CapabilityRule {
  capability: Capability;
  paths?: string[];
  commands?: string[];
  networkTargets?: string[];
}

export interface PolicyProfile {
  id: string;
  alwaysAllow: CapabilityRule[];
  approvalRequired: CapabilityRule[];
  hardDeny: CapabilityRule[];
}

export type AuthorityTier = "tier1_auto" | "tier2_chat_plan" | "tier3_core_otp" | "hard_deny";

export const HARD_DENY_CAPABILITY_SET = new Set<Capability>([
  "real_trading",
  "secrets.read",
  "docker.socket",
  "browser.personal_profile",
  "host.unrestricted",
]);

export const SCOPED_SHELL_EXECUTABLES = new Set<string>([
  "bash",
  "zsh",
  "sh",
  "powershell.exe",
  "pwsh",
]);

export const SENSITIVE_PATH_SEGMENT_RE =
  /^(?:\.ssh|local-config|credentials|secrets|secrets\.env|principal-policy\.json|\.env(?:\..+)?|.+\.(?:pem|key))$/i;

export function isSensitiveHostPath(targetPath: string | undefined): boolean {
  if (!targetPath) return false;
  return targetPath
    .split(/[\\/]/)
    .some((part) => part.length > 0 && SENSITIVE_PATH_SEGMENT_RE.test(part));
}

export function isProjectLocalExecutable(executable: string | undefined): boolean {
  if (!executable) return false;
  const norm = executable.replace(/\\/g, "/");
  if (norm.startsWith("/") || /^[A-Za-z]:/.test(norm) || norm.split("/").includes("..")) {
    return false;
  }
  return /^(?:\.\/)?(?:\.venv\/(?:bin|Scripts)|venv\/(?:bin|Scripts)|node_modules\/\.bin|bin)\/[A-Za-z0-9._+-]+$/.test(
    norm,
  );
}

/**
 * 3-tier authority classifier (RFM2612151325):
 * - hard_deny: real_trading, secrets.read, docker.socket, browser.personal_profile, host.unrestricted
 * - tier3_core_otp: sensitive auth/policy paths, coka.release cutover, destructive.fs, critical services
 * - tier2_chat_plan: project-scoped shells (with secret/system guards) and non-critical structural approvals
 * - tier1_auto: ordinary registered-root file/dir/build/test/deploy/allowlisted exec
 */
export function classifyAuthorityTier(
  request: Pick<CapabilityRequest, "capability" | "path" | "task" | "command" | "taskScope">,
  context?: {
    allowlistedCommands?: readonly string[];
    isCriticalServiceMutation?: boolean;
  },
): AuthorityTier {
  const allCaps = request.taskScope?.capabilities?.length
    ? request.taskScope.capabilities
    : [request.capability];
  if (allCaps.some((cap) => HARD_DENY_CAPABILITY_SET.has(cap))) {
    return "hard_deny";
  }

  const allPaths = [
    ...(request.path ? [request.path] : []),
    ...(request.taskScope?.paths ?? []),
  ];
  if (allPaths.some((p) => isSensitiveHostPath(p))) {
    return "tier3_core_otp";
  }
  if (
    request.task === "coka.release" ||
    allCaps.includes("destructive.fs") ||
    context?.isCriticalServiceMutation
  ) {
    return "tier3_core_otp";
  }

  const allCommands = [
    ...(request.command ? [request.command] : []),
    ...(request.taskScope?.commandSpecs ?? []),
  ];
  if (allCommands.some((cmd) => SCOPED_SHELL_EXECUTABLES.has(cmd.executable))) {
    return "tier2_chat_plan";
  }

  if (allCaps.some((cap) => cap === "host.exec") && allCommands.length > 0) {
    const allowlist = context?.allowlistedCommands ?? [];
    const allAllowed = allCommands.every(
      (cmd) =>
        allowlist.includes(cmd.executable) || isProjectLocalExecutable(cmd.executable),
    );
    if (!allAllowed && allowlist.length > 0) {
      return "tier2_chat_plan";
    }
  }

  return "tier1_auto";
}

export interface UnifiedAuthorityInput {
  request: CapabilityRequest;
  profile: PolicyProfile;
  grants?: CapabilityGrant[];
  allowlistedCommands?: readonly string[];
  autoAllowWithinRegisteredScope?: boolean;
  isCriticalServiceMutation?: boolean;
  now?: number;
}

export interface UnifiedAuthorityDecision extends PolicyDecision {
  authorityTier: AuthorityTier;
  approvalChannelHint: "none" | "chat-plan-signal" | "telegram-totp";
}

/**
 * Single unified authority evaluator (RFM2612151500):
 * Reconciles Hard Deny, 3-Tier Authority, ExecutorRegistry wildcard autoAllow,
 * and CapabilityPolicyEngine so registered auto-allowed scopes are never falsely
 * rejected or forced into unnecessary OTP prompts.
 */
export function evaluateUnifiedAuthority(input: UnifiedAuthorityInput): UnifiedAuthorityDecision {
  const tier = classifyAuthorityTier(input.request, {
    allowlistedCommands: input.allowlistedCommands,
    isCriticalServiceMutation: input.isCriticalServiceMutation,
  });

  if (tier === "hard_deny") {
    return {
      decision: "DENY",
      authorityTier: "hard_deny",
      approvalChannelHint: "none",
      reason: `Capability ${input.request.capability} is hard-denied by policy.`,
    };
  }

  const engine = new CapabilityPolicyEngine(input.profile, input.grants ?? []);
  const preview = engine.evaluatePreview(input.request, input.now ?? Date.now());

  if (preview.decision === "DENY") {
    return {
      ...preview,
      authorityTier: tier,
      approvalChannelHint: tier === "tier3_core_otp" ? "telegram-totp" : "none",
    };
  }

  if (preview.decision === "ALLOW") {
    return {
      ...preview,
      authorityTier: tier,
      approvalChannelHint: "none",
    };
  }

  if (tier === "tier1_auto" && input.autoAllowWithinRegisteredScope) {
    return {
      decision: "ALLOW",
      authorityTier: "tier1_auto",
      approvalChannelHint: "none",
      reason: `Tier 1 operation (${input.request.capability}) is auto-allowed within registered executor scope (0 OTP).`,
    };
  }

  if (tier === "tier2_chat_plan") {
    return {
      decision: "APPROVAL_REQUIRED",
      authorityTier: "tier2_chat_plan",
      approvalChannelHint: "chat-plan-signal",
      reason: `Tier 2 operation (${input.request.capability}) requires in-chat Shared Plan approval (1~4, 0 external OTP).`,
    };
  }

  return {
    ...preview,
    authorityTier: tier,
    approvalChannelHint: tier === "tier3_core_otp" ? "telegram-totp" : "chat-plan-signal",
  };
}

export interface CapabilityGrant {
  grantId: string;
  issuedBy: "human";
  approvalChannel: "local-ui" | "operator-cli" | "hardware" | "telegram-totp" | "chat-plan-signal";
  subjectId: string;
  providerLabel?: ProviderLabel;
  projectId: string;
  profileId?: string;
  capabilities: Capability[];
  paths?: string[];
  commands?: string[];
  commandSpecs?: CommandSpec[];
  networkTargets?: string[];
  issuedAt: number;
  expiresAt: number;
  maxUses: number;
  uses: number;
  revokedAt?: number;
  scopeDigest?: string;
  taskKinds?: string[];
  task?: string;
  workflowId?: string;
  planId?: string;
  planSha256?: string;
  writeTargets?: string[];
  nativeBinding?: NativeExecutionBinding;
}

export function grantScopeDigest(grant: CapabilityGrant): string {
  const sorted = (values?: string[]) => values ? [...new Set(values)].sort() : null;
  return createHash("sha256").update(JSON.stringify({
    subjectId: grant.subjectId, providerLabel: grant.providerLabel ?? null,
    projectId: grant.projectId, profileId: grant.profileId ?? null,
    task: grant.task ?? null, taskKinds: sorted(grant.taskKinds),
    workflowId: grant.workflowId ?? null, planId: grant.planId ?? null,
    planSha256: grant.planSha256?.toLowerCase() ?? null,
    writeTargets: sorted(grant.writeTargets?.map(p => path.resolve(p))),
    capabilities: sorted(grant.capabilities), paths: sorted(grant.paths?.map(p => path.resolve(p))),
    commands: sorted(grant.commands),
    commandSpecs: grant.commandSpecs?.map(s => JSON.stringify([s.executable, s.args ?? []])).sort() ?? null,
    networkTargets: sorted(grant.networkTargets),
    ...(grant.nativeBinding ? {nativeBinding:canonicalNativeBinding(grant.nativeBinding)} : {}),
  })).digest("hex");
}

export type PolicyDecisionKind = "ALLOW" | "APPROVAL_REQUIRED" | "DENY";

export interface PolicyDecision {
  decision: PolicyDecisionKind;
  reason: string;
  grantId?: string;
  remainingUses?: number;
}

function normalizedAbsolute(input: string): string {
  return path.resolve(input);
}

function isWithin(candidate: string, root: string): boolean {
  const norm = (s: string) => s.replace(/\\/g, "/").replace(/\/+$/, "");
  let v = norm(candidate), r = norm(root);
  if (/^[A-Za-z]:/.test(r) || /^[A-Za-z]:/.test(v)) {
    v = v.toLowerCase();
    r = r.toLowerCase();
    return v === r || v.startsWith(r + "/");
  }
  const c = normalizedAbsolute(candidate);
  const b = normalizedAbsolute(root);
  const rel = path.relative(b, c);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function commandName(spec: CommandSpec | undefined): string | undefined {
  if (!spec) {
    return undefined;
  }
  const executable = spec.executable.trim();
  if (!executable) {
    return undefined;
  }
  if (isProjectLocalExecutable(executable)) {
    return executable.replace(/\\/g, "/");
  }
  if (
    executable !== path.basename(executable) ||
    executable.includes("/") ||
    executable.includes("\\")
  ) {
    return undefined;
  }
  return executable;
}

function commandSpecMatches(request: CommandSpec, approved: CommandSpec): boolean {
  return (
    commandName(request) === commandName(approved) &&
    JSON.stringify(request.args ?? []) === JSON.stringify(approved.args ?? [])
  );
}

function matchesConstraints(
  request: CapabilityRequest,
  rule: Pick<CapabilityRule, "paths" | "commands" | "networkTargets">,
): boolean {
  if (rule.paths && rule.paths.length > 0) {
    if (!request.path || !rule.paths.some((root) => isWithin(request.path!, root))) {
      return false;
    }
  }

  if (rule.commands && rule.commands.length > 0) {
    const executable = commandName(request.command);
    if (!executable || !rule.commands.includes(executable)) {
      return false;
    }
  }

  if (rule.networkTargets && rule.networkTargets.length > 0) {
    if (!request.networkTarget || !rule.networkTargets.includes(request.networkTarget)) {
      return false;
    }
  }

  return true;
}

function ruleMatches(request: CapabilityRequest, rule: CapabilityRule): boolean {
  return request.capability === rule.capability && matchesConstraints(request, rule);
}

const absoluteScopePath = /^(?:\/|[A-Za-z]:[\\/])/;

function matchesWorkflowTargets(request: CapabilityRequest, grant: CapabilityGrant): boolean {
  const root = request.path;
  if (!root || !absoluteScopePath.test(root) ||
      root.split(/[\\/]/).some(part => part === ".." || part === ".") ||
      !grant.paths?.includes(root) || !grant.task || !grant.workflowId ||
      !grant.planId || !grant.planSha256) {
    return false;
  }
  const normalize = (targets: string[] | undefined) => {
    if (!targets?.length) return undefined;
    const names = targets.map(target => target.replace(/\\/g, "/"));
    if (names.some(name => /[\u0000-\u001f:]/.test(name) ||
        name.split("/").some(part => part === "" || part === "." || part === ".."))) {
      return undefined;
    }
    return [...new Set(names)].sort();
  };
  const approved = normalize(grant.writeTargets);
  const requested = normalize(request.writeTargets);
  return Boolean(approved && requested && JSON.stringify(approved) === JSON.stringify(requested));
}

export function grantMatches(
  request: CapabilityRequest,
  grant: CapabilityGrant,
  now: number,
  targetProfileId?: string,
): boolean {
  if (grant.issuedBy !== "human" || grant.revokedAt !== undefined) {
    return false;
  }
  if (grant.subjectId !== request.subjectId || grant.projectId !== request.projectId) {
    return false;
  }
  if (grant.nativeBinding || request.nativeBinding) {
    if (!validNativeExecutionBinding(grant.nativeBinding) || !validNativeExecutionBinding(request.nativeBinding) || JSON.stringify(canonicalNativeBinding(grant.nativeBinding)) !== JSON.stringify(canonicalNativeBinding(request.nativeBinding))) return false;
  }
  if (grant.scopeDigest && grant.scopeDigest !== grantScopeDigest(grant)) return false;
  if (grant.profileId && (targetProfileId !== grant.profileId || request.profileId !== grant.profileId)) return false;
  if (grant.taskKinds?.length ? !request.task || !grant.taskKinds.includes(request.task) : grant.task && request.task !== grant.task) return false;
  if (grant.workflowId && request.workflowId !== grant.workflowId) return false;
  if (grant.planId && request.planId !== grant.planId) return false;
  if (grant.planSha256 && request.planSha256?.toLowerCase() !== grant.planSha256.toLowerCase()) return false;
  if (grant.providerLabel !== undefined && request.providerLabel !== undefined && grant.providerLabel !== request.providerLabel) return false;
  if (grant.expiresAt <= now || grant.uses >= grant.maxUses) {
    return false;
  }
  if (!grant.capabilities.includes(request.capability)) {
    return false;
  }
  if (grant.writeTargets?.length) {
    if (request.workflowRootScope && grant.writeTargets.some(target => !absoluteScopePath.test(target))) {
      if (!matchesWorkflowTargets(request, grant)) return false;
    } else if (!request.path || !grant.writeTargets.some(
      target => isWithin(request.path!, target) || path.resolve(request.path!) === path.resolve(target),
    )) {
      return false;
    }
  }
  if (!matchesConstraints(request, {
    paths: grant.paths,
    commands: grant.taskKinds && !request.capability.endsWith(".exec") ? undefined : grant.commands,
    networkTargets: grant.taskKinds && !["loopback.http","tradingview.cdp"].includes(request.capability) ? undefined : grant.networkTargets,
  })) {
    return false;
  }
  if (
    grant.commandSpecs?.length && (!grant.taskKinds || request.capability.endsWith(".exec")) &&
    (!request.command || !grant.commandSpecs.some((approved) => commandSpecMatches(request.command!, approved)))
  ) {
    return false;
  }
  return true;
}

export class CapabilityPolicyEngine {
  constructor(
    private readonly profile: PolicyProfile,
    private readonly grants: CapabilityGrant[] = [],
  ) {}

  private evaluateInternal(
    request: CapabilityRequest,
    now: number,
    consumeGrant: boolean,
  ): PolicyDecision {
    if (this.profile.hardDeny.some((rule) => ruleMatches(request, rule))) {
      return {
        decision: "DENY",
        reason: `Capability ${request.capability} is hard-denied by profile ${this.profile.id}`,
      };
    }

    if (this.profile.alwaysAllow.some((rule) => ruleMatches(request, rule))) {
      return {
        decision: "ALLOW",
        reason: `Capability ${request.capability} is always allowed by profile ${this.profile.id}`,
      };
    }

    // Align registered principal ordinary host capabilities across CPAA/AGY workflows
    // without altering explicit taskScope/Native OTP-binding checks or bypassing hardDeny.
    const principal = principalPolicyForSubject(request.subjectId);
    if (
      principal &&
      !principal.entry.revoked &&
      !request.taskScope &&
      !request.task?.startsWith("service-") &&
      request.command?.executable !== "muse-ops" &&
      Boolean(request.workflowId || request.workflowRootScope || request.task) &&
      (request.capability === "host.read" ||
        request.capability === "host.write" ||
        request.capability === "host.exec") &&
      principal.entry.capabilities.includes(request.capability)
    ) {
      const targetPaths = request.path ? [request.path] : [principal.entry.root];
      const execReady =
        request.capability !== "host.exec" ||
        (principal.entry.exec.enabled &&
          (!request.command || /^[A-Za-z0-9._+-]+$/.test(request.command.executable)));
      if (execReady) {
        try {
          enforcePrincipalPolicy(
            request.subjectId,
            principal.entry.root,
            request.capability,
            targetPaths,
            request.writeTargets,
          );
          return {
            decision: "ALLOW",
            reason: `Capability ${request.capability} is allowed by registered principal policy (${principal.entry.subjectId})`,
          };
        } catch {
          // Fall through to approvalRequired / DENY when outside ordinary principal scope.
        }
      }
    }

    const approvalRule = this.profile.approvalRequired.find((rule) => ruleMatches(request, rule));
    if (!approvalRule) {
      return {
        decision: "DENY",
        reason: `No rule permits capability ${request.capability} under profile ${this.profile.id}`,
      };
    }

    const grant = this.grants.find((candidate) => grantMatches(request, candidate, now, this.profile.id));
    if (grant) {
      if (consumeGrant) {
        grant.uses += 1;
      }
      return {
        decision: "ALLOW",
        reason: "Matched active human-issued capability grant",
        grantId: grant.grantId,
        remainingUses: Math.max(0, grant.maxUses - grant.uses),
      };
    }

    return {
      decision: "APPROVAL_REQUIRED",
      reason: `Capability ${request.capability} requires an active human-issued grant`,
    };
  }

  evaluate(request: CapabilityRequest, now = Date.now()): PolicyDecision {
    return this.evaluateInternal(request, now, true);
  }

  evaluatePreview(request: CapabilityRequest, now = Date.now()): PolicyDecision {
    return this.evaluateInternal(request, now, false);
  }
}

export function revokeGrant(grant: CapabilityGrant, now = Date.now()): CapabilityGrant {
  grant.revokedAt = now;
  return grant;
}
