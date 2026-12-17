import type { EnrollmentRequestRecord, ExecutorRegistry } from "./executor-registry.js";
import type { AgentCoreDeviceRegistration } from "./agentcore-broker.js";
import { nativePathWithin } from "./execution-core.js";

/** Route ordinary registration to existing independently authenticated human
 * review. This is not a grant, auto-enrollment or a replacement for policy. */
export function ordinaryEnrollmentWebEligible(record: EnrollmentRequestRecord,
  registry: ExecutorRegistry, devices: readonly AgentCoreDeviceRegistration[],
  managedRoots: readonly string[]): boolean {
  const s = record.spec;
  const tasks = new Set(["project.read","project.write","project.test","project.exec"]);
  const capabilities = new Set(["host.read","host.write","host.exec"]);
  const workTypes = new Set(["file_ops","code_dev","command_script","build_test_debug","git_sync","cross_os_mac_win","docs_authoring","gdrive_backup_restore"]);
  if (record.state !== "OPERATOR_REVIEW_REQUIRED" || registry.getExecutor(s.executorId) ||
      s.backend !== "agentcore.native" || s.mode !== "auto" ||
      !["windows","macos"].includes(s.platform) || s.role !== "universal-host-executor" ||
      s.purpose === "COKA_DEPLOYMENT" || s.perReleaseHumanApprovalRequired || s.expiresAt != null ||
      s.excludedAuthority || !s.capabilities.length || !s.capabilities.every(x=>capabilities.has(x)) ||
      !s.supportedWorkTypes.length || !s.supportedWorkTypes.every(x=>workTypes.has(x)) ||
      !s.projectScopes.length || s.projectScopes.length > 16) return false;
  const live=devices.filter(d=>d.deviceId===s.deviceId && d.platform===s.platform &&
      d.nativeDirect===true && d.backends.includes("agentcore.native"));
  if(live.length!==1)return false;
  return s.projectScopes.every(p=>{
    if(p.projectId==="*" || p.kind==="wildcard" || p.allowedExecutables ||
       !p.allowedTasks.length || !p.allowedTasks.every(t=>tasks.has(t)) ||
       !managedRoots.some(root=>nativePathWithin(p.root,root)))return false;
    const matches=live[0]!.projects.filter(q=>q.projectId===p.projectId);
    return matches.length===1 && nativePathWithin(p.root,matches[0]!.root) &&
      nativePathWithin(matches[0]!.root,p.root);
  });
}
