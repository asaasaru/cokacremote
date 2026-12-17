import { createHash } from "node:crypto";

import express from "express";

import { type AgentCoreBackend, type AgentCoreSafeResult, type AgentCoreJob, AgentCoreBroker, AgentCorePersistenceError, BrokerMaintenanceDrainError } from "./agentcore-broker.js";
import { tokensEqual } from "../../src/auth.js";
import type { BackendHealthRegistry } from "./backend-health.js";
import type { BackendCircuitBreaker } from "./circuit-breaker.js";

/** Structural config slice this module needs. The connector-next AppConfig
 * does not carry agentcore fields yet; once config.ts adds
 * agentcoreDeviceKeyHashes (legacy: MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON)
 * the full AppConfig satisfies this type without changes here. */
export interface AgentCoreHttpConfig {
  agentcoreDeviceKeyHashes: Record<string, string>;
}

const BACKENDS = new Set<AgentCoreBackend>(["agentcore.native", "agentcore.antigravity"]);
const PLATFORMS = new Set(["macos", "windows"]);
const TERMINAL = new Set(["completed", "failed", "blocked", "cancelled"]);
// Native permits a 128 KiB raw read and 256 KiB aggregate results. JSON
// quoting and Unicode escaping expand both the nested output and wire body.
// Bound this authenticated result route separately; other routes retain 128 KiB.
const NATIVE_RESULT_OUTPUT_MAX_BYTES = 1024 * 1024;
const RESULT_ENVELOPE_LIMIT = "2mb";

function authenticateDevice(
  request: express.Request,
  config: AgentCoreHttpConfig,
): string | undefined {
  const deviceId = request.header("x-coka-agentcore-device")?.trim();
  const supplied = request.header("x-coka-agentcore-key") ?? "";
  if (!deviceId) {
    return undefined;
  }
  const expectedHash = config.agentcoreDeviceKeyHashes[deviceId];
  const suppliedHash = supplied
    ? createHash("sha256").update(supplied).digest("hex")
    : "";
  if (!expectedHash || !supplied || !tokensEqual(suppliedHash, expectedHash)) {
    return undefined;
  }
  return deviceId;
}

function stringArray(
  value: unknown,
  name: string,
  maxItems = 100,
  maxLength = 2048,
): string[] | undefined {
  if (value === undefined) {
    return undefined;
  }
  if (
    !Array.isArray(value) ||
    value.length > maxItems ||
    value.some((item) => typeof item !== "string" || item.length > maxLength)
  ) {
    throw new Error(`invalid_${name}`);
  }
  return value as string[];
}

function safeResult(value: unknown, native = false): AgentCoreSafeResult {
  if (value === undefined) {
    return {};
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error("invalid_result");
  }
  const body = value as Record<string, unknown>;
  const result: AgentCoreSafeResult = {};
  for (const field of ["summary", "errorCode", "errorMessage"] as const) {
    const item = body[field];
    if (item !== undefined) {
      if (typeof item !== "string" || item.length > 10_000) {
        throw new Error(`invalid_${field}`);
      }
      result[field] = item;
    }
  }
  if (body.output !== undefined) {
    if (typeof body.output !== "string" || (native
      ? Buffer.byteLength(body.output, "utf8") > NATIVE_RESULT_OUTPUT_MAX_BYTES
      : body.output.length > 65_536)) {
      throw new Error("invalid_output");
    }
    result.output = body.output;
  }
  result.facts = stringArray(body.facts, "facts", 100, 4096);
  result.changedPaths = stringArray(body.changedPaths, "changedPaths");
  result.deniedActions = stringArray(body.deniedActions, "deniedActions");
  result.evidencePaths = stringArray(body.evidencePaths, "evidencePaths");
  if (body.testsPassed !== undefined) {
    if (typeof body.testsPassed !== "boolean") {
      throw new Error("invalid_testsPassed");
    }
    result.testsPassed = body.testsPassed;
  }
  return result;
}

export function registerAgentCoreRoutes(
  app: express.Express,
  config: AgentCoreHttpConfig,
  broker: AgentCoreBroker,
  health: BackendHealthRegistry,
  circuits: BackendCircuitBreaker,
  onTerminal?: (job:AgentCoreJob) => void,
  onBuzzEvent?: (deviceId:string,body:unknown)=>Promise<{eventId:string;requestId:string;state:string;safeFallback:boolean}>,
): void {
  const json = express.json({ limit: "128kb" });
  const parseResultJson = express.json({ limit: RESULT_ENVELOPE_LIMIT });
  const resultJson: express.RequestHandler = (request, response, next) => {
    parseResultJson(request, response, (error?: unknown) => {
      if (error && typeof error === "object" && "type" in error
          && error.type === "entity.too.large") {
        response.status(413).json({ error: "result_envelope_too_large" });
        return;
      }
      next(error);
    });
  };

  const authorized = (
    request: express.Request,
    response: express.Response,
  ): string | undefined => {
    if (!broker.enabled()) {
      response.status(404).json({ error: "not_found" });
      return undefined;
    }
    const deviceId = authenticateDevice(request, config);
    if (!deviceId) {
      response.status(401).json({ error: "unauthorized" });
      return undefined;
    }
    return deviceId;
  };

  if(onBuzzEvent){
    app.post("/internal/agentcore/buzz-event",express.json({limit:"2kb"}),async(request,response)=>{
      const deviceId=authorized(request,response);
      if(!deviceId)return;
      try{
        if(!broker.activeDevices().some(d=>d.deviceId===deviceId)){
          response.status(403).json({error:"event_device_inactive"});return;
        }
        response.json(await onBuzzEvent(deviceId,request.body));
      }catch{
        // No caller-controlled detail, no replay or fallback on transport error.
        response.status(409).json({error:"event_ingress_rejected"});
      }
    });
  }

  app.post("/internal/agentcore/register", json, (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const body = request.body as Record<string, unknown>;
      const platform = body.platform;
      const version = body.version;
      const fingerprint = body.fingerprint;
      const projectsRaw = body.projects;
      const backendsRaw = body.backends;
      if (
        typeof platform !== "string" ||
        !PLATFORMS.has(platform) ||
        typeof version !== "string" ||
        version.length < 1 ||
        version.length > 128 ||
        typeof fingerprint !== "string" ||
        fingerprint.length < 1 ||
        fingerprint.length > 256 ||
        !Array.isArray(projectsRaw) ||
        projectsRaw.length < 1 ||
        projectsRaw.length > 100 ||
        !Array.isArray(backendsRaw) ||
        backendsRaw.length < 1 ||
        backendsRaw.length > 2
      ) {
        response.status(400).json({ error: "invalid_registration" });
        return;
      }
      const projects = projectsRaw.map((item) => {
        if (!item || typeof item !== "object" || Array.isArray(item)) {
          throw new Error("invalid_projects");
        }
        const projectId = (item as Record<string, unknown>).projectId;
        const root = (item as Record<string, unknown>).root;
        if (
          typeof projectId !== "string" ||
          projectId.length < 1 ||
          projectId.length > 128 ||
          typeof root !== "string" ||
          root.length < 1 ||
          root.length > 2048
        ) {
          throw new Error("invalid_projects");
        }
        const kind=(item as Record<string,unknown>).kind;
        if(kind!==undefined&&kind!=="git"&&kind!=="directory")throw new Error("invalid_project_kind");
        return { projectId, root, ...(kind?{kind:kind as "git"|"directory"}:{}) };
      });
      const backends = backendsRaw.map((backend) => {
        if (typeof backend !== "string" || !BACKENDS.has(backend as AgentCoreBackend)) {
          throw new Error("invalid_backends");
        }
        return backend as AgentCoreBackend;
      });
      // Pre-OTP readiness: preserve the worker's verified executable pins so OTP is
      // never issued for a command the worker cannot run.
      const otpRaw = body.otpExecutables;
      let otpExecutables: string[] | undefined;
      if (otpRaw !== undefined) {
        if (
          !Array.isArray(otpRaw) ||
          otpRaw.length > 64 ||
          otpRaw.some((x) => typeof x !== "string" || !/^[A-Za-z0-9._+-]{1,64}$/.test(x))
        ) {
          throw new Error("invalid_otp_executables");
        }
        otpExecutables = [...new Set(otpRaw as string[])];
      }
      const pinModeRaw = body.otpPinMode;
      if (pinModeRaw !== undefined && pinModeRaw !== "pinned" && pinModeRaw !== "path") {
        throw new Error("invalid_otp_pin_mode");
      }
      let otpExecutableDigests: Record<string,string> | undefined;
      if (body.otpExecutableDigests !== undefined) {
        const raw=body.otpExecutableDigests;
        if (!raw || typeof raw!=="object" || Array.isArray(raw)) throw new Error("invalid_otp_executable_digests");
        const entries=Object.entries(raw);
        if (entries.length>64 || entries.some(([name,digest])=>
          !/^[A-Za-z0-9._+-]{1,64}$/.test(name) || typeof digest!=="string" || !/^[a-f0-9]{64}$/.test(digest))) throw new Error("invalid_otp_executable_digests");
        if (!otpExecutables || entries.length!==otpExecutables.length || entries.some(([name])=>!otpExecutables!.includes(name)) || (pinModeRaw!=="pinned" && entries.length>0)) throw new Error("inconsistent_otp_executable_digests");
        otpExecutableDigests=Object.fromEntries(entries) as Record<string,string>;
      }
      const releaseId=body.releaseId;
      const manifestDigest=body.manifestDigest;
      const protocolVersion=body.protocolVersion;
      const workerPid=body.workerPid;
      const workerStartedAt=body.workerStartedAt;
      const releaseVerified=body.releaseVerified;
      if (releaseId!==undefined && (typeof releaseId!=="string" || !/^[A-Za-z0-9._-]{1,128}$/.test(releaseId))) throw new Error("invalid_release_id");
      if (manifestDigest!==undefined && (typeof manifestDigest!=="string" || !/^[a-f0-9]{64}$/.test(manifestDigest))) throw new Error("invalid_manifest_digest");
      if (protocolVersion!==undefined && (typeof protocolVersion!=="string" || !/^[A-Za-z0-9._-]{1,64}$/.test(protocolVersion))) throw new Error("invalid_protocol_version");
      if (workerPid!==undefined && (!Number.isSafeInteger(workerPid) || (workerPid as number)<1)) throw new Error("invalid_worker_pid");
      if (workerStartedAt!==undefined && (!Number.isSafeInteger(workerStartedAt) || (workerStartedAt as number)<0)) throw new Error("invalid_worker_started_at");
      if (releaseVerified!==undefined && typeof releaseVerified!=="boolean") throw new Error("invalid_release_verification");
      if (releaseVerified===true && (releaseId===undefined || manifestDigest===undefined || protocolVersion===undefined)) throw new Error("incomplete_release_verification");
      const device = broker.register({
        deviceId,
        platform: platform as "macos" | "windows",
        version,
        fingerprint,
        projects,
        backends,
        nativeDirect: body.nativeDirect === true,
        ...(otpExecutables !== undefined ? { otpExecutables } : {}),
        ...(otpExecutableDigests !== undefined ? { otpExecutableDigests } : {}),
        ...(pinModeRaw !== undefined ? { otpPinMode: pinModeRaw as "pinned" | "path" } : {}),
        ...(releaseId !== undefined ? {releaseId:releaseId as string} : {}),
        ...(manifestDigest !== undefined ? {manifestDigest:manifestDigest as string} : {}),
        ...(protocolVersion !== undefined ? {protocolVersion:protocolVersion as string} : {}),
        ...(workerPid !== undefined ? {workerPid:workerPid as number} : {}),
        ...(workerStartedAt !== undefined ? {workerStartedAt:workerStartedAt as number} : {}),
        ...(releaseVerified !== undefined ? {releaseVerified:releaseVerified as boolean} : {}),
      });
      for (const backend of device.backends) {
        const record = health.markHealthy(backend, device.lastSeenAt);
        circuits.observe(record, device.lastSeenAt);
      }
      response.json({
        device: {
          deviceId: device.deviceId,
          platform: device.platform,
          version: device.version,
          fingerprint: device.fingerprint,
          projects: device.projects,
          backends: device.backends,
          lastSeenAt: device.lastSeenAt,
        },
      });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 400).json({
        error: error instanceof Error ? error.message : "invalid_registration",
      });
    }
  });

  app.post("/internal/agentcore/heartbeat", json, (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const device = broker.heartbeat(deviceId);
      for (const backend of device.backends) {
        const record = health.markHealthy(backend, device.lastSeenAt);
        circuits.observe(record, device.lastSeenAt);
      }
      response.json({ ok: true, lastSeenAt: device.lastSeenAt });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 409).json({
        error: error instanceof Error ? error.message : "heartbeat_failed",
      });
    }
  });

  app.post("/internal/agentcore/poll", json, async (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const waitMs=request.body?.waitMs??0;
      if (!Number.isInteger(waitMs)||waitMs<0||waitMs>10000) throw new Error("invalid_waitMs");
      const job = await broker.waitForJob(deviceId,waitMs);
      response.json({ job: job ?? null });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 409).json({
        error: error instanceof Error ? error.message : "poll_failed",
      });
    }
  });

  app.post('/internal/agentcore/cancel-status',json,(request,response)=>{
    const deviceId=authorized(request,response);if(!deviceId)return;
    const job=broker.getForDevice(String(request.body?.requestId??''),deviceId);
    if(!job){response.status(404).json({error:'unknown_request'});return;}
    response.json({cancelRequested:Boolean(job.cancelRequested)});
  });

  app.get("/internal/agentcore/maintenance/status", (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const { lease, activeReleaseRequestId, ...counts } = broker.maintenanceStatus();
      response.json({ ...counts, lease: lease?.deviceId === deviceId ? lease : null,
        activeReleaseRequestId: activeReleaseRequestId && broker.getForDevice(activeReleaseRequestId, deviceId) ? activeReleaseRequestId : null });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 500).json({
        error: error instanceof Error ? error.message : "maintenance_status_failed",
      });
    }
  });

  app.post("/internal/agentcore/maintenance/acquire", json, (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const body = (request.body ?? {}) as Record<string, unknown>;
      const requestId = typeof body.requestId === "string" ? body.requestId : "";
      const job = broker.getForDevice(requestId, deviceId);
      const proof = job?.cokaReleaseApproval;
      const now = Date.now();
      if (!job || job.status !== "leased" || job.task !== "coka.release" ||
          job.backend !== "agentcore.antigravity" || proof?.action !== "deploy" ||
          proof.expiresAt <= now || body.releaseTag !== proof.tag ||
          body.batch !== proof.batch || body.fingerprint !== proof.fingerprint ||
          body.grantId !== proof.grantId || body.ownerExecutor !== "exec-mac-cdh-release") {
        response.status(403).json({error:"maintenance_release_binding_required"});
        return;
      }
      const ttlSec = Math.min(typeof body.ttlSec === "number" ? body.ttlSec : 300,
        Math.floor((proof.expiresAt - now) / 1000));
      const lease = broker.acquireMaintenanceLease({
        releaseTag: proof.tag, batch: proof.batch, fingerprint: proof.fingerprint,
        grantId: proof.grantId, ownerExecutor: "exec-mac-cdh-release", deviceId, requestId, ttlSec,
      }, now);
      response.json({ ok: true, lease, status: broker.maintenanceStatus() });
    } catch (error) {
      if (error instanceof BrokerMaintenanceDrainError) {
        response.status(409).json({
          error: error.errorCode,
          message: error.message,
          maintenanceDeferred: true,
          retryAfterMs: error.retryAfterMs,
          lease: error.lease,
        });
        return;
      }
      response.status(error instanceof AgentCorePersistenceError ? 503 : 400).json({
        error: error instanceof Error ? error.message : "maintenance_acquire_failed",
      });
    }
  });

  app.post("/internal/agentcore/maintenance/release", json, (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const body = (request.body ?? {}) as Record<string, unknown>;
      const lease = broker.getMaintenanceLease();
      if (!lease) { response.json({ok:true,released:false}); return; }
      if (lease.deviceId !== deviceId || body.requestId !== lease.requestId ||
          body.leaseId !== lease.leaseId || body.grantId !== lease.grantId ||
          !lease.requestId || !broker.getForDevice(lease.requestId, deviceId)) {
        response.status(403).json({error:"maintenance_release_binding_required"});
        return;
      }
      const result = broker.releaseMaintenanceLease({leaseId:lease.leaseId});
      response.json({ ok: true, ...result, status: broker.maintenanceStatus() });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 409).json({
        error: error instanceof Error ? error.message : "maintenance_release_failed",
      });
    }
  });

  app.post("/internal/agentcore/result", (request, response, next) => {
    // Reject unauthenticated bodies before allocating the larger parser budget.
    if (authorized(request, response)) next();
  }, resultJson, (request, response) => {
    const deviceId = authorized(request, response);
    if (!deviceId) return;
    try {
      const body = request.body as Record<string, unknown>;
      const requestId = body.requestId;
      const status = body.status;
      if (
        typeof requestId !== "string" ||
        !/^[0-9a-fA-F-]{36}$/.test(requestId) ||
        typeof status !== "string" ||
        !TERMINAL.has(status)
      ) {
        response.status(400).json({ error: "invalid_result_envelope" });
        return;
      }
      const previous = broker.getForDevice(requestId, deviceId);
      const result = safeResult(body.result, previous?.backend === "agentcore.native");
      const job = broker.complete(
        deviceId,
        requestId,
        status as "completed" | "failed" | "blocked" | "cancelled",
        result,
      );
      onTerminal?.(job);
      // A negative read-only admission result describes this Plan, not the
      // worker's health or a provider-wide authorization failure. The actual
      // mutation remains blocked; unrelated work and later verified admission
      // must not be disabled by this expected result.
      const planAdmissionBlocked =
        job.task === "project.read" && job.capability === "host.read" &&
        job.readOperation === "plan_approval_check" &&
        status === "blocked" && result.errorCode === "PLAN_APPROVAL_UNVERIFIED";
      if (previous?.status !== status && !planAdmissionBlocked) {
        const backendStatus =
          status === "completed" ? "HEALTHY" : status === "blocked" ? "POLICY_DENIED" : "DEGRADED";
        const record = health.update(job.backend, backendStatus, {
          reason:
            result.errorMessage ??
            (status === "completed" ? "AgentCore request completed" : `AgentCore request ${status}`),
        });
        circuits.observe(record);
      }
      response.json({ ok: true, requestId: job.requestId, status: job.status });
    } catch (error) {
      response.status(error instanceof AgentCorePersistenceError ? 503 : 409).json({
        error: error instanceof Error ? error.message : "result_failed",
      });
    }
  });
}
