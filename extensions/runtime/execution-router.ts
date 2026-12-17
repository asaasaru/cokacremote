import type { PolicyDecisionKind } from "./capability-policy.js";
import {
  type BackendHealthRecord,
  type BackendHealthStatus,
  type BackendId,
  BackendHealthRegistry,
} from "./backend-health.js";
import { BackendCircuitBreaker } from "./circuit-breaker.js";
import type { ExecutionTaskKind } from "./execution-adapters.js";
import {
  type ExecutionMode,
  FallbackPolicy,
} from "./fallback-policy.js";

export interface ExecutionRouteRequest {
  task: ExecutionTaskKind;
  mode?: ExecutionMode;
  policyDecision: PolicyDecisionKind;
  preferredBackend?: BackendId;
  backendEligible?: (backend: BackendId) => boolean;
}

export type RouteDecisionKind =
  | "ROUTE"
  | "PROBE"
  | "APPROVAL_REQUIRED"
  | "BLOCKED_POLICY"
  | "UNAVAILABLE";

export interface SkippedRoute {
  backend: BackendId;
  status: BackendHealthStatus;
  reason: string;
}

export interface ExecutionRouteDecision {
  decision: RouteDecisionKind;
  backend?: BackendId;
  degraded?: boolean;
  reason: string;
  policyLocation?: string;
  skipped: SkippedRoute[];
}

function skipReason(record: BackendHealthRecord, circuitAllowed: boolean): string {
  if (!circuitAllowed) {
    return `circuit open for ${record.backend}`;
  }
  return record.reason ?? `backend status is ${record.status}`;
}

export class ExecutionRouter {
  constructor(
    private readonly health: BackendHealthRegistry,
    private readonly circuits: BackendCircuitBreaker,
    private readonly fallback: FallbackPolicy = new FallbackPolicy(),
  ) {}

  route(request: ExecutionRouteRequest, now = Date.now()): ExecutionRouteDecision {
    if (request.policyDecision === "DENY") {
      return {
        decision: "BLOCKED_POLICY",
        reason: "Capability policy denied the action; executor fallback is prohibited.",
        policyLocation: "capability-policy.ts:hardDeny",
        skipped: [],
      };
    }
    if (request.policyDecision === "APPROVAL_REQUIRED") {
      return {
        decision: "APPROVAL_REQUIRED",
        reason: "Capability approval must be completed before executor selection.",
        policyLocation: "capability-policy.ts:approvalRequired",
        skipped: [],
      };
    }

    let candidates = this.fallback.candidates(request.task, request.mode ?? "auto");
    if (request.preferredBackend) {
      if (!candidates.includes(request.preferredBackend)) {
        return {
          decision: "UNAVAILABLE",
          reason: `Explicit backend ${request.preferredBackend} is not eligible for ${request.task} in mode ${request.mode ?? "auto"}.`,
          skipped: [],
        };
      }
      candidates = [
        request.preferredBackend,
        ...candidates.filter((backend) => backend !== request.preferredBackend),
      ];
    }
    if (candidates.length === 0) {
      return {
        decision: "UNAVAILABLE",
        reason: `Execution mode ${request.mode ?? "auto"} has no valid backend for ${request.task}.`,
        skipped: [],
      };
    }

    const skipped: SkippedRoute[] = [];
    const degraded: BackendId[] = [];
    const unknown: BackendId[] = [];
    const healthyRdc: BackendId[] = [];
    // Save the limited RDC quota until Native and CPAA/AGY alternatives
    // are known to be ineligible or unavailable.
    const rdcLast = !request.preferredBackend && (request.mode ?? "auto") !== "rdc";

    // Prefer RDC over extra model delegation when a *trusted* Native health
    // report indicates technical failure or latency degradation. Authorization
    // is evaluated above, and only the existing eligible/healthy RDC route
    // may be selected. A POLICY_DENIED or APPROVAL_REQUIRED decision cannot
    // reach this branch; lack of an RDC grant is not an invitation to bypass.
    const nativeHealth = this.health.get("agentcore.native");
    const nativeTechnicalFallback =
      nativeHealth.status === "UNAVAILABLE" ||
      (nativeHealth.status === "DEGRADED" &&
        /(?:latency|slow|timeout)/i.test(nativeHealth.reason ?? ""));
    if (
      !request.preferredBackend &&
      (request.mode ?? "auto") === "auto" &&
      nativeTechnicalFallback &&
      candidates.includes("remote_desktop") &&
      (!request.backendEligible || request.backendEligible("remote_desktop"))
    ) {
      const rdcHealth = this.health.get("remote_desktop");
      this.circuits.observe(rdcHealth, now);
      const rdcAllowed = this.circuits.canAttempt("remote_desktop", now);
      if (rdcHealth.status === "HEALTHY" && rdcAllowed) {
        return {
          decision: "ROUTE", backend: "remote_desktop", degraded: false,
          reason: "Trusted Native technical degradation; switch to eligible healthy RDC.",
          skipped,
        };
      }
      if (rdcHealth.status === "UNKNOWN" && rdcAllowed) {
        return {
          decision: "PROBE", backend: "remote_desktop", degraded: true,
          reason: "Trusted Native technical degradation; verify RDC before fallback.",
          skipped,
        };
      }
    }

    if (request.preferredBackend && request.backendEligible && !request.backendEligible(request.preferredBackend)) {
      return { decision: "UNAVAILABLE", reason: "Pinned provider has no active AgentCore project/path registration.", skipped: [] };
    }
    if (request.preferredBackend) {
      const backend = request.preferredBackend;
      const record = this.health.get(backend);
      this.circuits.observe(record, now);
      if (record.status === "POLICY_DENIED") {
        return {
          decision: "BLOCKED_POLICY",
          reason: `${backend} reported POLICY_DENIED; fallback is intentionally prohibited.`,
          skipped: [{ backend, status: record.status, reason: record.reason ?? "policy denied" }],
        };
      }
      const circuitAllowed = this.circuits.canAttempt(backend, now);
      if (record.status === "HEALTHY" && circuitAllowed) {
        return { decision: "ROUTE", backend, degraded: false, reason: `Pinned explicit backend ${backend}; verified healthy.`, skipped };
      }
      if (record.status === "UNKNOWN" && circuitAllowed) {
        return { decision: "PROBE", backend, degraded: true, reason: `Pinned explicit backend ${backend}; bounded live probe required before fallback.`, skipped };
      }
      if (record.status === "DEGRADED" && circuitAllowed) {
        return { decision: "ROUTE", backend, degraded: true, reason: `Pinned explicit backend ${backend}; degraded but eligible.`, skipped };
      }
      skipped.push({ backend, status: record.status, reason: `Explicit backend unavailable: ${skipReason(record, circuitAllowed)}` });
      candidates = candidates.filter((candidate) => candidate !== backend);
    }

    for (const backend of candidates) {
      if (request.backendEligible && !request.backendEligible(backend)) {
        skipped.push({backend, status:this.health.get(backend).status, reason:"No active AgentCore route for this exact project/path."});
        continue;
      }
      const record = this.health.get(backend);
      this.circuits.observe(record, now);

      if (record.status === "POLICY_DENIED") {
        return {
          decision: "BLOCKED_POLICY",
          reason: `${backend} reported POLICY_DENIED; fallback is intentionally prohibited.`,
          skipped: [
            ...skipped,
            { backend, status: record.status, reason: record.reason ?? "policy denied" },
          ],
        };
      }

      const circuitAllowed = this.circuits.canAttempt(backend, now);
      if (record.status === "HEALTHY" && circuitAllowed) {
        if (rdcLast && backend === "remote_desktop") {
          healthyRdc.push(backend);
          continue;
        }
        return {
          decision: "ROUTE",
          backend,
          degraded: false,
          reason: `Selected healthy backend ${backend} using fallback profile ${this.fallback.profileId()}.`,
          skipped,
        };
      }
      if (record.status === "DEGRADED" && circuitAllowed) {
        degraded.push(backend);
        continue;
      }
      if (record.status === "UNKNOWN" && circuitAllowed) {
        unknown.push(backend);
        continue;
      }

      skipped.push({
        backend,
        status: record.status,
        reason: skipReason(record, circuitAllowed),
      });
    }

    if (rdcLast && healthyRdc.length) {
      // Probe or try previous eligible alternatives before any RDC call.
      for (const backend of candidates) {
        if (backend === "remote_desktop") continue;
        if (unknown.includes(backend)) {
          return {
            decision: "PROBE", backend, degraded: true,
            reason: "Bounded alternative probe before last-resort RDC.", skipped,
          };
        }
        if (degraded.includes(backend)) {
          return {
            decision: "ROUTE", backend, degraded: true,
            reason: "Degraded alternative before last-resort RDC.", skipped,
          };
        }
      }
      return {
        decision: "ROUTE", backend: "remote_desktop", degraded: false,
        reason: "Only eligible healthy backend remaining is last-resort RDC.", skipped,
      };
    }

    for (const backend of degraded) {
      return {
        decision: "ROUTE",
        backend,
        degraded: true,
        reason: `No healthy backend was available; selected degraded backend ${backend}.`,
        skipped,
      };
    }

    for (const backend of unknown) {
      return {
        decision: "PROBE",
        backend,
        degraded: true,
        reason: `Backend ${backend} has no fresh verified health observation; allow one bounded live probe instead of treating stale/unknown telemetry as failure.`,
        skipped,
      };
    }

    return {
      decision: "UNAVAILABLE",
      reason: `No eligible backend is currently available for ${request.task}.`,
      skipped,
    };
  }
}
