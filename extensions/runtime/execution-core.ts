import path from "node:path";

/** Cross-OS lexical path checks; worker realpath/ACL remains authoritative. */
export function nativeAbsolutePath(value: string): boolean {
  return value.startsWith("/") || /^[A-Za-z]:[\\/]/.test(value) || /^\\\\[^\\]+\\[^\\]+/.test(value);
}
function nativePathStyle(value: string): "win" | "posix" | undefined {
  if (/^[A-Za-z]:[\\/]/.test(value) || /^(?:\\\\|\/\/)[^\\/]+[\\/][^\\/]+/.test(value)) return "win";
  if (value.startsWith("/") && !value.startsWith("//")) return "posix";
  return undefined;
}
export function nativePathSafe(value: string): boolean {
  if (!value || /[\x00-\x1f]/.test(value) || value.split(/[\\/]/).includes("..")) return false;
  // Device namespaces and drive-relative paths are not portable root identities.
  if (/^(?:\\\\|\/\/)[?.][\\/]/.test(value) || /^[A-Za-z]:(?![\\/])/.test(value)) return false;
  if (value.startsWith("\\") && !nativePathStyle(value)) return false;
  if (value.startsWith("//") && !nativePathStyle(value)) return false;
  const windows = nativePathStyle(value) === "win";
  if (windows && value.replace(/^[A-Za-z]:/, "").split(/[\\/]/).some(s => s.endsWith(" ") || (s !== "." && s.endsWith(".")) || s.includes(":"))) return false;
  return true;
}
export function nativePathWithin(value: string, root: string): boolean {
  const style = nativePathStyle(root);
  if (!style || nativePathStyle(value) !== style || !nativePathSafe(value) || !nativePathSafe(root)) return false;
  const api = style === "win" ? path.win32 : path.posix;
  const normCase = (s: string): string => {
    const nfc = api.normalize(s.normalize("NFC"));
    return style === "win" || /^\/users\//i.test(nfc) ? nfc.toLowerCase() : nfc;
  };
  const rel = api.relative(normCase(root), normCase(value));
  return rel === "" || (!api.isAbsolute(rel) && rel !== ".." && !rel.startsWith(".." + api.sep));
}
export function nativePathForRoot(raw: string, root: string): string {
  if (!nativePathSafe(raw) || !nativePathStyle(root)) throw new Error("invalid native path or traversal rejected");
  const style = nativePathStyle(root);
  if (nativeAbsolutePath(raw)) {
    if (nativePathStyle(raw) !== style) throw new Error("path OS differs from registered project");
    return raw;
  }
  if (style === "win" && raw.split(/[\\/]/).some(s => s.endsWith(" ") || (s !== "." && s.endsWith(".")) || s.includes(":"))) {
    throw new Error("invalid Windows relative path");
  }
  return (style === "win" ? path.win32 : path.posix).resolve(root, raw);
}

type NativeTargetEntry = { project: { projectId: string; root: string; kind?: string }; device: { deviceId: string } };
export function nativeProjectSlug(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "");
}
/** Exact ID or existing unique compatibility alias; only '*' requests path discovery.
 * All absolute paths must select the same unique longest registered root.
 * No device inference from caller location, default Mac, or an empty path.
 * An explicitly selected device constrains, never broadens, the candidate set.
 */
export function resolveNativeTargetCandidate<T extends NativeTargetEntry>(
  entries: readonly T[], projectId: string, paths: readonly string[],
  registered: readonly T[] = entries, deviceId?: string,
): T | undefined {
  if (paths.some(p => !nativePathSafe(p))) return undefined;
  const absolute = paths.filter(nativeAbsolutePath);
  const active = entries.filter(e => !deviceId || e.device.deviceId === deviceId);
  const known = registered.filter(e => !deviceId || e.device.deviceId === deviceId);
  const longest = (matches: readonly T[]) => {
    const sorted = [...matches].sort((a,b) => b.project.root.length-a.project.root.length);
    return !sorted.length || (sorted.length>1 && sorted[0]!.project.root.length===sorted[1]!.project.root.length) ? undefined : sorted[0];
  };
  const matchesPaths = (e: T) => absolute.every(p => nativePathWithin(p,e.project.root));
  if (projectId === "*") {
    if (!absolute.length) return undefined;
    // Include inactive registered roots in ambiguity detection, then require the chosen one active.
    const chosen = longest(known.filter(e => e.project.kind === "directory" && matchesPaths(e)));
    return chosen && active.find(e => e.device.deviceId===chosen.device.deviceId && e.project.projectId===chosen.project.projectId && e.project.root===chosen.project.root);
  }
  let matches = known.filter(e => e.project.projectId === projectId);
  if (!matches.length) {
    const slug = nativeProjectSlug(projectId);
    if (!slug) return undefined;
    matches = known.filter(e => nativeProjectSlug(e.project.projectId) === slug);
  }
  if (!matches.length) return undefined;
  // Unique exact identity may use separately authorized principal dataRoots;
  // the caller still validates every path and the worker checks containment.
  const chosen = matches.length === 1 ? matches[0] : absolute.length ? longest(matches.filter(matchesPaths)) : undefined;
  return chosen && active.find(e => e.device.deviceId===chosen.device.deviceId && e.project.projectId===chosen.project.projectId && e.project.root===chosen.project.root);
}


/**
 * Shared execution core helpers used across native-tools, execution-tools,
 * and universal-execution-tools so path resolution, task inference, and
 * non-stop execution_wait contracts behave identically everywhere.
 */
export function resolveEffectiveTask(
  capability: string,
  explicitTask?: string,
): string | undefined {
  const trimmed = explicitTask?.trim();
  if (trimmed) return trimmed;
  if (capability === "host.exec") return "project.exec";
  if (capability === "host.write") return "project.write";
  if (capability === "host.read") return "project.read";
  return undefined;
}

export function resolveProjectRelativePath(
  candidate: string,
  projectRoot?: string,
): string {
  const trimmed = candidate.trim();
  if (!trimmed || path.isAbsolute(trimmed) || !projectRoot?.trim()) {
    return trimmed;
  }
  return path.resolve(projectRoot.trim(), trimmed);
}

export function buildNonStopWaitHint(
  requestId: string,
  stillPending: boolean,
  waitMs = 45000,
): {
  mustContinueInSameTurn: boolean;
  mandatoryNextToolCall?: {
    tool: "execution_wait";
    arguments: { requestId: string; waitMs: number };
  };
} {
  if (!stillPending) {
    return { mustContinueInSameTurn: false };
  }
  return {
    mustContinueInSameTurn: true,
    mandatoryNextToolCall: {
      tool: "execution_wait",
      arguments: { requestId, waitMs },
    },
  };
}

export function buildNonStopGuard(stillPending: boolean): {
  mustContinueInSameTurn: boolean;
  reportOnlyForbidden: boolean;
  pauseRequiresCauseAndCountermeasure: boolean;
} {
  return {
    mustContinueInSameTurn: stillPending,
    reportOnlyForbidden: stillPending,
    pauseRequiresCauseAndCountermeasure: true,
  };
}
