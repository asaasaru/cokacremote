/**
 * Read-only transition adapter for an existing authorized Native read operation.
 * The binding must originate in the trusted server-side admission/transport.
 * It is not an authorization mechanism; callers may not supply their own binding.
 */
import type { RequestIdentity } from "./receipt-state.js";
import type { ExecutionObservation } from "./receipt-coordinator.js";

export interface NativeReadBinding {
  readonly transportRequestId: string;
  readonly subjectId: string;
  readonly deviceId: string;
  readonly projectId: string;
  readonly actionDigest: string;
}

interface NativeStatus {
  readonly request?: {
    readonly requestId?: unknown;
    readonly subjectId?: unknown;
    readonly deviceId?: unknown;
    readonly projectId?: unknown;
    readonly backend?: unknown;
    readonly capability?: unknown;
    readonly actionDigest?: unknown;
    readonly status?: unknown;
    readonly result?: { readonly testsPassed?: unknown };
  };
  readonly completionScope?: unknown;
  readonly operationComplete?: unknown;
}

/** Project only an authenticated observation of the exact, original read. */
export function projectNativeReadObservation(identity: RequestIdentity, binding: NativeReadBinding, response: unknown): ExecutionObservation {
  const status = response && typeof response === "object" ? response as NativeStatus : undefined;
  const r = status?.request;
  if (!r || !binding.transportRequestId || !binding.subjectId || !binding.deviceId || !binding.projectId
      || !/^[a-f0-9]{64}$/.test(binding.actionDigest)
      || r.requestId !== binding.transportRequestId
      || r.subjectId !== binding.subjectId || r.deviceId !== binding.deviceId
      || r.projectId !== binding.projectId || r.actionDigest !== binding.actionDigest
      || r.backend !== "agentcore.native" || r.capability !== "host.read"
      || identity.requestId !== binding.transportRequestId || identity.digest !== binding.actionDigest
      || identity.subject !== binding.subjectId || identity.device !== binding.deviceId) {
    return {...identity,state:"uncertain"};
  }
  // An operation receipt is not proof of completion of a larger task.
  if (status?.completionScope === "operation" && r.status === "completed" && r.result?.testsPassed === true) {
    return {...identity,state:"succeeded"};
  }
  if (r.status === "queued" || r.status === "leased") return {...identity,state:"running"};
  // Unknown, blocked, expired, or lost evidence is not a permission to replay.
  if (r.status === "failed" && r.result?.testsPassed === false) return {...identity,state:"failed"};
  return {...identity,state:"uncertain"};
}
