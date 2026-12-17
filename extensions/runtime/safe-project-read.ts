import path from "node:path";
import { principalPolicyForSubject, principalWithin } from "./principal-policy.js";
import type { AgentCoreBroker } from "./agentcore-broker.js";

const SAFE_EXTENSIONS = new Set([
  ".md", ".txt", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
  ".py", ".pine", ".go", ".rs", ".rb", ".css", ".html", ".java", ".cs",
  ".c", ".cpp", ".h", ".hpp", ".sh",
  ".json", ".yaml", ".yml", ".toml", ".plist", ".sql", ".xml", ".ini", ".conf", ".csv", ".log",
]);
const RESTRICTED_PART = /(^\.env|^\.ssh$|^\.git$|^local-config$|^secrets(?:\.env)?$|^credentials$|^id_rsa$|^id_ed25519$|\.pem$|\.p12$|\.key$)/i;

function setFromEnvironment(value: string | undefined): Set<string> {
  return new Set((value ?? "").split(",").map(item => item.trim()).filter(Boolean));
}

/**
 * Additional, explicit authorization for small ordinary source/doc reads ONLY.
 * Being registered as an AgentCore project does not itself grant read access.
 * The worker must separately canonicalize and enforce project containment.
 */
export function safeProjectTextReadAllowed(
  subjectId: string, projectId: string, targetPath: string | undefined,
  maxBytes: number | undefined, broker: AgentCoreBroker,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  if (!targetPath || targetPath.includes("\0")) return false;
  // Registered, subject-scoped principals may read ordinary project source without
  // a second opt-in list. The project/device and sensitive-path checks still apply.
  const principal = principalPolicyForSubject(subjectId);
  const registered = Boolean(principal && !principal.entry.revoked && principal.entry.capabilities.includes("host.read") && principalWithin(targetPath, principal.entry.root) && !principal.entry.protectedReadPaths.some(root => principalWithin(targetPath, root)));
  if (!registered && !setFromEnvironment(env.MCP_SAFE_READ_SUBJECTS).has(subjectId)) return false;
  if (!registered && !setFromEnvironment(env.MCP_SAFE_READ_PROJECT_IDS).has(projectId)) return false;
  if (maxBytes !== undefined && (!Number.isInteger(maxBytes) || maxBytes < 1 || maxBytes > 32_000)) return false;
  for (const device of broker.activeDevices()) {
    for (const project of device.projects) {
      if (project.projectId !== projectId || project.kind !== "git") continue;
      const hostPath = device.platform === "windows" ? path.win32 : path.posix;
      if (!hostPath.isAbsolute(targetPath) || !hostPath.isAbsolute(project.root)) continue;
      if (device.platform === "windows" && (/^\\\\/.test(targetPath) || /^\\\\/.test(project.root))) continue;
      const relative = hostPath.relative(project.root, targetPath);
      if (!relative || relative === ".." || relative.startsWith(".." + hostPath.sep) || hostPath.isAbsolute(relative)) continue;
      const segments = relative.split(/[\\/]/);
      if (segments.some(segment => !segment || RESTRICTED_PART.test(segment))) continue;
      if (!SAFE_EXTENSIONS.has(hostPath.extname(relative).toLowerCase())) continue;
      // Require the exact active registration, not just a string-matching root.
      if (!broker.canRoute("agentcore.native", projectId, targetPath)
          && !broker.canRoute("agentcore.antigravity", projectId, targetPath)) continue;
      return true;
    }
  }
  return false;
}
