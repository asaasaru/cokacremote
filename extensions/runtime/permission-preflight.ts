import path from "node:path";
import { isolatedPilot, isIsolatedPilot, isolatedPilotDenial } from "./isolated-pilot-policy.js";
import type { ApprovalBroker } from "./approval-broker.js";
import type { AgentCoreDeviceRegistration } from "./agentcore-broker.js";
import {
  CapabilityPolicyEngine,
  classifyAuthorityTier,
  isProjectLocalExecutable,
  SCOPED_SHELL_EXECUTABLES,
  type AuthorityTier,
  type CapabilityRequest,
  type NativeExecutionBinding,
} from "./capability-policy.js";
import { getPolicyProfile } from "./policy-profiles.js";
import {
  enforcePrincipalPolicy,
  principalApprovalEligible,
  principalPolicyForSubject,
  principalWithin,
} from "./principal-policy.js";

export type PreflightDecision =
  | "ALLOW"
  | "REUSE"
  | "APPROVAL_REQUIRED"
  | "PIN_REQUIRED"
  | "DENY";

export interface PermissionPreflightInput {
  subjectId: string;
  projectId: string;
  projectRoot: string;
  device: AgentCoreDeviceRegistration;
  op:
    | "read"
    | "stat"
    | "write"
    | "patch"
    | "trash"
    | "clean_cache"
    | "list_dir"
    | "mkdir"
    | "copy"
    | "move"
    | "batch"
    | "pipeline"
    | "exec";
  executable?: string;
  args?: string[];
  expectedCommand?: {executable: string; args: string[]};
  paths: string[];
  allowlistedCommands: string[];
  nativeBinding?: NativeExecutionBinding;
  approvals?: ApprovalBroker;
  serviceTarget?: string;
  isManagedServiceCall?: boolean;
}

export interface PermissionPreflightReport {
  decision: PreflightDecision;
  projectId: string;
  projectRoot: string;
  deviceId: string;
  platform: string;
  otpPinMode: "pinned" | "path";
  executablePinned?: boolean;
  nativeBindingReady?: boolean;
  reusableGrant?: {
    grantId: string;
    requestId: string;
    remainingUses: number;
    maxUses: number;
    expiresAt: number;
  };
  reason: string;
  authorityTier?: AuthorityTier;
  approvalChannelHint?: "none" | "chat-plan-signal" | "telegram-totp" | "web-operator";
  policyLocation?: string;
  remediation?: string;
}

/**
 * Inspect project, device, pin, principal policy, and active grants in one place
 * before dispatching or requesting a new OTP.
 */
export function inspectNativePermissionPreflight(
  input: PermissionPreflightInput,
  now = Date.now(),
): PermissionPreflightReport {
  const otpPinMode: "pinned" | "path" =
    input.device.otpPinMode ?? (input.device.platform === "windows" ? "pinned" : "path");
  const base: Omit<PermissionPreflightReport, "decision" | "reason"> = {
    projectId: input.projectId,
    projectRoot: input.projectRoot,
    deviceId: input.device.deviceId,
    platform: input.device.platform,
    otpPinMode,
  };

  const pilot = isIsolatedPilot(input.projectId,input.device.deviceId);
  const denial = isolatedPilotDenial({projectId:input.projectId,deviceId:input.device.deviceId,
    root:input.projectRoot,op:input.op,executable:input.executable,args:input.args});
  if (denial) return {...base,decision:"DENY",reason:denial};
  const principal = principalPolicyForSubject(input.subjectId);
  const userPath = Boolean(
    principal?.entry.exec.enabled &&
      principal.entry.exec.runtime === "workstation" &&
      principal.entry.exec.commandPolicy === "user-path",
  );

  if (input.op === "exec") {
    const exe = input.executable ?? "";
    const args = input.args ?? [];
    if (input.expectedCommand && (exe !== input.expectedCommand.executable || JSON.stringify(args) !== JSON.stringify(input.expectedCommand.args ?? []))) {
      return { ...base, decision: "DENY", reason: `Request differs from the approved exact argv for this scope (${input.expectedCommand.executable} ${JSON.stringify(input.expectedCommand.args ?? [])}).` };
    }
    if (input.isManagedServiceCall && !input.serviceTarget) {
      return { ...base, decision: "ALLOW", authorityTier: "tier1_auto", approvalChannelHint: "none", reason: "Standard managed service call allowed without OTP." };
    }
    if (!pilot && !input.serviceTarget && !input.expectedCommand && (userPath || input.allowlistedCommands.includes(exe) || isProjectLocalExecutable(exe))) {
      return { ...base, decision: "ALLOW", authorityTier: "tier1_auto", approvalChannelHint: "none", reason: `Executable "${exe}" is allowed within registered project scope.` };
    }
    if (!pilot && !input.serviceTarget && SCOPED_SHELL_EXECUTABLES.has(exe)) {
      const activeShellGrant = input.approvals?.findActiveMatchingGrant(
        {
          subjectId: input.subjectId,
          projectId: input.projectId,
          capability: "host.exec",
          path: input.projectRoot,
          command: { executable: exe, args },
        },
        now,
      );
      if (activeShellGrant) {
        return {
          ...base,
          decision: "REUSE",
          authorityTier: "tier2_chat_plan",
          approvalChannelHint: "none",
          reusableGrant: {
            grantId: activeShellGrant.grant.grantId,
            requestId: activeShellGrant.pending.requestId,
            remainingUses: Math.max(0, activeShellGrant.grant.maxUses - activeShellGrant.grant.uses),
            maxUses: activeShellGrant.grant.maxUses,
            expiresAt: activeShellGrant.grant.expiresAt,
          },
          reason: "Active chat-plan shell grant found; reuse without duplicate approval.",
        };
      }
      return {
        ...base,
        decision: "APPROVAL_REQUIRED",
        authorityTier: "tier2_chat_plan",
        approvalChannelHint: "chat-plan-signal",
        reason: `Project-scoped shell "${exe}" requires in-chat Shared Plan approval (1~4), not external OTP.`,
      };
    }
    if (!input.approvals) {
      return { ...base, decision: "DENY", reason: "Approval broker unavailable for non-allowlisted executable." };
    }
    if (!input.serviceTarget && otpPinMode === "pinned") {
      if (input.device.otpExecutables === undefined) {
        return {
          ...base,
          decision: "PIN_REQUIRED",
          executablePinned: false,
          nativeBindingReady: false,
          reason: `Target ${input.device.platform} worker did not advertise otp_executable_paths.`,
          remediation: `Re-register worker with current AgentCore release and run sync_otp_pins.py --apply --target ${input.device.platform === "windows" ? "windows" : "mac"}.`,
        };
      }
      if (!input.device.otpExecutables.includes(exe)) {
        return {
          ...base,
          decision: "PIN_REQUIRED",
          executablePinned: false,
          nativeBindingReady: false,
          reason: `Executable "${exe}" is not registered in otp_executable_paths on ${input.device.deviceId}.`,
          remediation: `Register "${exe}" in otp-executable-pins.${input.device.platform === "windows" ? "windows" : "macos"}.json and run sync_otp_pins.py --apply.`,
        };
      }
      if (!input.nativeBinding) {
        return {
          ...base,
          decision: "PIN_REQUIRED",
          executablePinned: true,
          nativeBindingReady: false,
          reason: `Executable "${exe}" cannot be bound to verified release/SHA-256 digest.`,
          remediation: "Verify release-manifest.json and otpExecutableDigests on the target worker.",
        };
      }
    }

    const active = input.approvals.findActiveMatchingGrant(
      {
        subjectId: input.subjectId,
        projectId: input.projectId,
        capability: "host.exec",
        path: input.serviceTarget ?? input.projectRoot,
        command: { executable: exe, args },
        nativeBinding: input.serviceTarget ? undefined : input.nativeBinding,
      },
      now,
    );
    if (active && (!pilot || (active.pending.request.planId && active.pending.request.planSha256 &&
      active.pending.request.taskScope?.commandSpecs?.length === 1 &&
      active.pending.request.taskScope.commandSpecs[0]?.executable === isolatedPilot.command.executable &&
      JSON.stringify(active.pending.request.taskScope.commandSpecs[0]?.args) === JSON.stringify(isolatedPilot.command.args)))) {
      return {
        ...base,
        decision: "REUSE",
        executablePinned: true,
        nativeBindingReady: Boolean(input.nativeBinding),
        reusableGrant: {
          grantId: active.grant.grantId,
          requestId: active.pending.requestId,
          remainingUses: Math.max(0, active.grant.maxUses - active.grant.uses),
          maxUses: active.grant.maxUses,
          expiresAt: active.grant.expiresAt,
        },
        reason: "Active matching OTP grant found; reuse without duplicate OTP.",
      };
    }

    const request: CapabilityRequest = {
      subjectId: input.subjectId,
      projectId: input.projectId,
      profileId: "coka-base",
      capability: "host.exec",
      path: input.serviceTarget ?? input.projectRoot,
      task: "project.exec",
      command: { executable: exe, args },
      nativeBinding: input.serviceTarget ? undefined : input.nativeBinding,
    };
    const eligible = principal
      ? principalApprovalEligible(request)
      : new CapabilityPolicyEngine(getPolicyProfile("coka-base")).evaluatePreview(request).decision ===
        "APPROVAL_REQUIRED";
    const tier = classifyAuthorityTier(request, {
      allowlistedCommands: input.allowlistedCommands,
      isCriticalServiceMutation: Boolean(input.serviceTarget),
    });
    // The ordinary authority tier is not the implemented Native grant channel.
    // Only the scoped-shell branch above actually accepts a chat Plan signal.
    const channel = input.approvals.approvalGuidance("", request).approvalChannel === "web-operator"
      ? "web-operator" : "telegram-totp";
    return eligible
      ? {
          ...base,
          decision: "APPROVAL_REQUIRED",
          authorityTier: tier,
          approvalChannelHint: channel,
          executablePinned: otpPinMode === "pinned" ? true : undefined,
          nativeBindingReady: Boolean(input.nativeBinding),
          reason: pilot
            ? "Isolated Plan requires exact registered human approval before dispatch."
            : channel === "web-operator"
              ? `Executable "${exe}" requires exact operator web approval.`
              : `Executable "${exe}" requires exact Native OTP approval; chat Plan alone does not satisfy this execution binding.`,
        }
      : { ...base, decision: "DENY", authorityTier: tier, reason: `Executable "${exe}" is denied by policy.` };
  }

  const isWrite =
    input.op === "write" ||
    input.op === "patch" ||
    input.op === "trash" ||
    input.op === "clean_cache" ||
    input.op === "mkdir" ||
    input.op === "copy" ||
    input.op === "move";
  if (!isWrite) {
    try {
      enforcePrincipalPolicy(input.subjectId, input.projectRoot, "host.read", input.paths);
      return { ...base, decision: "ALLOW", authorityTier: "tier1_auto", approvalChannelHint: "none", reason: "Read/list operation allowed." };
    } catch (err) {
      return { ...base, decision: "DENY", authorityTier: "tier3_core_otp", reason: err instanceof Error ? err.message : "Read denied" };
    }
  }

  try {
    enforcePrincipalPolicy(input.subjectId, input.projectRoot, "host.write", input.paths);
    return { ...base, decision: "ALLOW", authorityTier: "tier1_auto", approvalChannelHint: "none", reason: "Write/directory operation allowed without OTP." };
  } catch (err) {
    const targetPath = path.resolve(input.projectRoot, input.paths[0] ?? ".");
    if (input.approvals) {
      const active = input.approvals.findActiveMatchingGrant(
        {
          subjectId: input.subjectId,
          projectId: input.projectId,
          capability: "host.write",
          path: targetPath,
        },
        now,
      );
      if (active) {
        return {
          ...base,
          decision: "REUSE",
          reusableGrant: {
            grantId: active.grant.grantId,
            requestId: active.pending.requestId,
            remainingUses: Math.max(0, active.grant.maxUses - active.grant.uses),
            maxUses: active.grant.maxUses,
            expiresAt: active.grant.expiresAt,
          },
          reason: "Active matching write grant found; reuse without duplicate OTP.",
        };
      }
    }
    const scopedRoot = principal?.entry.otpWriteRoots.find((root) => principalWithin(targetPath, root));
    const req: CapabilityRequest = {
      subjectId: input.subjectId,
      projectId: input.projectId,
      profileId: "coka-base",
      capability: "host.write",
      path: targetPath,
      task: "project.write",
      taskScope: scopedRoot ? { capabilities: ["host.write"], paths: [scopedRoot] } : undefined,
    };
    const eligible =
      principal &&
      principalApprovalEligible(req) &&
      new CapabilityPolicyEngine(getPolicyProfile("coka-base")).evaluatePreview(req).decision ===
        "APPROVAL_REQUIRED";
    return eligible
      ? { ...base, decision: "APPROVAL_REQUIRED", reason: "Protected write path requires scoped OTP approval." }
      : { ...base, decision: "DENY", reason: err instanceof Error ? err.message : "Write denied" };
  }
}
