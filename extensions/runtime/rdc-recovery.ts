import { mkdirSync, openSync, closeSync } from "node:fs";
import { dirname } from "node:path";
import type { BackendHealthRecord, BackendHealthRegistry } from "./backend-health.js";

export type RdcRecoveryTrigger = "status" | "task_start" | "manual";

/** Bounded, operator-attested usage + ping results. Not proof from the RDC vendor. */
export interface RdcRecoveryEvidence {
  deviceId: string;
  observedAt: number;
  callsLeftPercent: number;
  quotaCleared: boolean;
  pingSucceeded: boolean;
}

/** A health reporter MUST supply fresh, internally consistent evidence. */
export function validRdcRecoveryEvidence(
  input: unknown,
  now = Date.now(),
): input is RdcRecoveryEvidence {
  if (!input || typeof input !== "object" || Array.isArray(input)) return false;
  const v = input as Record<string, unknown>;
  return (
    typeof v.deviceId === "string" &&
    v.deviceId.length > 0 &&
    v.deviceId.length <= 128 &&
    Number.isSafeInteger(v.observedAt) &&
    Number(v.observedAt) >= now - 300_000 &&
    Number(v.observedAt) <= now + 30_000 &&
    typeof v.callsLeftPercent === "number" &&
    Number.isFinite(v.callsLeftPercent) &&
    v.callsLeftPercent > 0 &&
    v.callsLeftPercent <= 100 &&
    v.quotaCleared === true &&
    v.pingSucceeded === true
  );
}

/** Pure advice, never polls or changes health. */
export function rdcRecoveryAdvice(
  health: BackendHealthRecord,
  trigger: RdcRecoveryTrigger,
  now = Date.now(),
) {
  if (health.backend !== "remote_desktop" ||
      health.status !== "RATE_LIMITED" || !health.manualActionRequired) {
    return { probe: false, action: "NORMAL_ROUTING" } as const;
  }
  if (trigger === "manual") {
    return { probe: true, action: "CHECK_USAGE_THEN_BOUNDED_PING" } as const;
  }
  // No background timer. The reset instant MUST come from an authenticated
  // provider observation. Without it, task-start must not spend an RDC call.
  if (trigger === "task_start" &&
      health.retryAfter !== undefined &&
      Number.isFinite(health.retryAfter) &&
      now >= health.retryAfter &&
      now - health.observedAt >= 86_400_000) {
    return { probe: true, action: "ONE_RESET_GATED_USAGE_CHECK" } as const;
  }
  return { probe: false, action: "WAIT_FOR_PROMPT_OR_VERIFIED_RESET" } as const;
}


/**
 * Issue task-start advice only once per provider-supplied retryAfter window.
 *
 * The MCP HTTP server creates a new tool-registration closure for every call,
 * so the in-memory gate is keyed by the SHARED health registry, not the server.
 * When configured, the atomic claim also prevents repeated suggestions after
 * a process restart and across separate worker processes sharing a state file.
 *
 * This is advice only: claiming a window does NOT invoke RDC or mark it healthy.
 */
const taskStartWindows = new WeakMap<BackendHealthRegistry, Set<number>>();

export function rdcTaskStartRecoveryAdvice(
  registry: BackendHealthRegistry,
  stateFile?: string,
  now = Date.now(),
) {
  const health = registry.get("remote_desktop");
  const advice = rdcRecoveryAdvice(health, "task_start", now);
  if (!advice.probe || health.retryAfter === undefined) return advice;

  let seen = taskStartWindows.get(registry);
  if (!seen) {
    seen = new Set<number>();
    taskStartWindows.set(registry, seen);
  }
  const window = health.retryAfter;
  if (seen.has(window)) {
    return { probe: false, action: "RESET_WINDOW_ALREADY_ADVISED" } as const;
  }

  if (stateFile) {
    // No time-based polling or remote calls. The provider reset timestamp
    // identifies one cross-process durable claim; 'wx' is atomic.
    const claim = stateFile + ".rdc-recovery-probe/" + window + ".once";
    try {
      mkdirSync(dirname(claim), { recursive: true, mode: 0o700 });
    } catch {
      return { probe: false, action: "PROBE_GATE_UNAVAILABLE" } as const;
    }
    try {
      const fd = openSync(claim, "wx", 0o600);
      closeSync(fd);
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "EEXIST") {
        seen.add(window);
        return { probe: false, action: "RESET_WINDOW_ALREADY_ADVISED" } as const;
      }
      // Fail closed if durable storage cannot be written.
      return { probe: false, action: "PROBE_GATE_UNAVAILABLE" } as const;
    }
  }
  seen.add(window);
  return advice;
}
