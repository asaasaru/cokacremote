import { createOwnerEventRuntime } from "./mcp-events-owner.js";
import { readWakeEnrollment, createRegisteredWakeIngress } from "./mcp-events-ingress.js";
import { EventLedger, registerMcpEvents, type McpEvents } from "./mcp-events.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { readFileSync } from "node:fs";
import { ApprovalBroker } from "./approval-broker.js";
import { registerApprovalTools } from "./approval-tools.js";

import type { AppConfig } from "./config.js";
import { registerBuzzTools, type BuzzService } from "./buzz-tools.js";
import { OwnerBuzzService } from "./buzz-service.js";
import { AgentCoreBroker } from "./agentcore-broker.js";
import { BackendHealthRegistry } from "./backend-health.js";
import { BackendCircuitBreaker } from "./circuit-breaker.js";
import { FallbackPolicy } from "./fallback-policy.js";
import { RecoveryWorkflow } from "./recovery-workflow.js";
import { ExecutorRegistry } from "./executor-registry.js";
import { UniversalExecutionLedger } from "./universal-execution-ledger.js";
import { registerExecutionTools } from "./execution-tools.js";
import { registerUniversalExecutionTools } from "./universal-execution-tools.js";
import { createApprovalResumeHandler, reconcileNativeContinuation } from "./approval-resume.js";
import { AccountProfiles } from "./account-profiles.js";
import path from "node:path";
import { existsSync } from "node:fs";

import { ProcessManager } from "../../src/process-manager.js";
import { createServices as createCoreServices, type McpServices as CoreServices } from "../../src/mcp-server.js";
import { loadTelegramTotpSettings } from "./telegram-totp-approval.js";
import type { Express } from "express";
import { registerAccountProfileRoutes } from "./account-profiles-http.js";
import { registerBackendHealthRoutes } from "./backend-health-http.js";
import { registerAgentCoreRoutes } from "./agentcore-http.js";
import { registerExecutorRegistryRoutes } from "./executor-registry-http.js";
import { registerApprovalRoutes } from "./approval-http.js";
import { registerTelegramTotpRoutes } from "./telegram-totp-approval.js";
import { configurePrincipalApprovals, executionOptions } from "./native-tools.js";


export interface RuntimeServices extends CoreServices {
  buzz?: BuzzService;
  events?: McpEvents;
  observeReply?: ReturnType<typeof createOwnerEventRuntime>["onPublishedReply"];
  detachWake?: () => void;
  approvalBroker?: ApprovalBroker;
  agentcoreBroker?: AgentCoreBroker;
  health?: BackendHealthRegistry;
  circuits?: BackendCircuitBreaker;
  fallback?: FallbackPolicy;
  recovery?: RecoveryWorkflow;
  executorRegistry?: ExecutorRegistry;
  universalLedger?: UniversalExecutionLedger;
  accountProfiles?: AccountProfiles;
}

export function createRuntimeServices(config: AppConfig, sharedAccounts?: AccountProfiles): RuntimeServices {
  const accounts = sharedAccounts ?? new AccountProfiles(config.oauthEnabled ? path.join(path.dirname(config.oauthStateFile), "account-profiles.json") : undefined);
  const buzz =
    config.buzzRegistryFile && config.buzzReceiptsFile && config.buzzAgentWrapper
      ? new OwnerBuzzService({
          registryFile: config.buzzRegistryFile,
          receiptsFile: config.buzzReceiptsFile,
          wrapperPath: config.buzzAgentWrapper,
        })
      : undefined;
  // coka-approval 이식: MCP_APPROVAL_NATIVE=true일 때만 네이티브 등록한다.
  // 운영 카탈로그의 http 프록시와 도구명이 겹치므로, 카탈로그에서
  // coka-approval을 제거하는 전환과 동시에 켠다(실행제어 브로커와 상태 공유 전제).
  let approvalBroker: ApprovalBroker | undefined;
  if (config.approvalNativeEnabled || config.executionNativeEnabled) {
    approvalBroker = new ApprovalBroker();
    // Preserve the legacy signed approval ledger. Never silently start memory-only.
    const stateFile = config.approvalStateFile ?? (config.agentcoreStateFile ? config.agentcoreStateFile + ".approvals" : undefined);
    const key = config.approvalStateKeyFile ? readFileSync(config.approvalStateKeyFile, "utf8").trim() : loadTelegramTotpSettings()?.bridgeKey;
    if (!stateFile || !key) throw new Error("APPROVAL_PERSISTENCE_REQUIRED");
    if (!existsSync(stateFile)) throw new Error("APPROVAL_STATE_MISSING");
    approvalBroker.configurePersistence(stateFile, key);
    // webPlan 적격 판정은 approval-http 이식 시 등록한다(구 엔진과 동일 로직).
    if (buzz) {
      // 브로커→Buzz 승인 알림 배선 (구 엔진 mcp-server와 동일 계약).
      approvalBroker.setApprovalNoticeHandler((subject, event) => buzz.notifyCommittedApproval(subject, event));
    }
    console.log(JSON.stringify({ event: "approval_broker_initialized", persistent: true, historicalExpiredGrants: approvalBroker.historicalExpiredGrantCount(), buzzNotice: Boolean(buzz) }));
  }
  // execution-control/agentcore/deployment 네이티브 이식 배선.
  // MCP_EXECUTION_NATIVE=true일 때만 구성한다. 상태 파일 단일 writer 불변조건:
  // 구 엔진이 같은 상태 파일을 쓰는 동안에는 켜지 않는다(컷오버 시 구 writer 정지 후 활성화).
  let execution: Pick<RuntimeServices, "agentcoreBroker" | "health" | "circuits" | "fallback" | "recovery" | "executorRegistry" | "universalLedger" | "accountProfiles"> = {};
  if (config.executionNativeEnabled && approvalBroker) {
    const health = new BackendHealthRegistry();
    health.markHealthy("coka_local");
    const accountProfiles = accounts;
    approvalBroker.setRequesterLabelResolver(subject => accountProfiles.status(subject)?.label);
    const agentcoreBroker = new AgentCoreBroker(
      new Set(Object.keys(config.agentcoreDeviceKeyHashes)),
      {
        deviceStaleMs: config.agentcoreDeviceStaleMs,
        jobTtlMs: config.agentcoreJobTtlMs,
        executionTimeoutMs: config.agentcoreExecutionTimeoutMs,
        stateFilePath: config.agentcoreStateFile,
        canAccessSubject: (caller, owner) => accountProfiles.canAccess(caller, owner),
        authorizedSubjects: subject => accountProfiles.authorizedSubjects(subject),
        legacyOwner: id => accountProfiles.legacyOwner(id),
      },
    );
    const executorRegistry = new ExecutorRegistry(config.executorRegistryFile);
    const universalLedger = new UniversalExecutionLedger(config.universalLedgerFile);
    approvalBroker.setApprovalResumeHandler(createApprovalResumeHandler({ config, agentcoreBroker, approvalBroker, executorRegistry, universalLedger }));
    agentcoreBroker.setNativeReadinessHandler(() => approvalBroker!.reconcileReadyNative());
    for (const job of agentcoreBroker.releaseJobsForAudit()) approvalBroker.retainReleaseExecutionEvidence(job);
    agentcoreBroker.setBeforeTerminalPrune(job => {
      approvalBroker!.retainNativeTerminalReceipt(job);
      approvalBroker!.retainReleaseExecutionEvidence(job);
    });
    if (executorRegistry.hasAnyExecutors() && process.env.COKA_AUTO_SEED_MISSING_DEFAULTS !== "false") {
      try { executorRegistry.ensureMissingDefaults("server-split-brain-guard"); }
      catch (error) { console.warn("executor registry baseline guard skipped:", error instanceof Error ? error.message : String(error)); }
    }
    execution = { agentcoreBroker, health, circuits: new BackendCircuitBreaker(), fallback: new FallbackPolicy(), recovery: new RecoveryWorkflow(), executorRegistry, universalLedger, accountProfiles };
    console.log(JSON.stringify({ event: "execution_native_initialized", stateFile: Boolean(config.agentcoreStateFile), devices: Object.keys(config.agentcoreDeviceKeyHashes).length }));
  }
  if (buzz) {
    try {
      console.log(JSON.stringify({ event: "buzz_service_initialized", bindings: buzz.registrySummary() }));
    } catch (error) {
      console.error("buzz service registry failed to load:", error instanceof Error ? error.message : String(error));
    }
  }
  return {
    ...(buzz ? { buzz } : {}),
    ...(approvalBroker ? { approvalBroker } : {}),
    ...execution,
    accountProfiles: accounts,
    ...createCoreServices(config),
    processManager: new ProcessManager({
      maxRetainedOutputBytes:config.maxRetainedProcessOutputBytes,
      processRetentionMs:config.processRetentionMs,maxProcesses:config.maxProcesses,
      defaultMaxOutputBytes:config.maxOutputBytes,
      environmentAllowlist:["PATH","HOME","USER","LOGNAME","SHELL","TMPDIR","TEMP","TMP","LANG","LC_ALL","LC_CTYPE","TERM","SYSTEMROOT","SystemRoot","COMSPEC","PATHEXT","USERPROFILE","APPDATA","LOCALAPPDATA"],
      blockedEnvironmentPrefixes:["MCP_","COKA_"],
    }),
  };
}

export function registerRuntimeTools(server: McpServer, config: AppConfig, services: RuntimeServices): void {
  if (services.buzz) registerBuzzTools(server, config, services.buzz, services.observeReply);
  if (services.buzz && services.events) registerMcpEvents(server, services.events);
  if (services.approvalBroker) registerApprovalTools(server, config, services.approvalBroker, services.agentcoreBroker, undefined, services.universalLedger);
  if (services.approvalBroker && services.agentcoreBroker && services.health && services.circuits && services.fallback && services.recovery && services.executorRegistry && services.universalLedger) {
    registerExecutionTools(server, config, services.approvalBroker, {
      health: services.health, circuits: services.circuits, fallback: services.fallback,
      recovery: services.recovery, agentcoreBroker: services.agentcoreBroker,
      executorRegistry: services.executorRegistry, universalLedger: services.universalLedger,
    });
    registerUniversalExecutionTools(server, config, {
      agentcoreBroker: services.agentcoreBroker, approvalBroker: services.approvalBroker,
      health: services.health, circuits: services.circuits,
      executorRegistry: services.executorRegistry, universalLedger: services.universalLedger,
    });
  }
}

export function registerRuntimeRoutes(app: Express, config: AppConfig, services: RuntimeServices, activeGrant?: (owner:string)=>Promise<boolean>): void {
  const file = process.env.MCP_EVENTS_ENROLLMENT_FILE?.trim();
  let onNotice: ReturnType<typeof createRegisteredWakeIngress>["onNotice"] | undefined;
  if (file) {
    const broker = services.agentcoreBroker;
    if (!config.oauthEnabled || !activeGrant || !broker || !(services.buzz instanceof OwnerBuzzService) || services.events)
      throw Error("events require authenticated owner and native broker");
    const e = readWakeEnrollment(file);
    if (!config.agentcoreDeviceKeyHashes[e.deviceId]) throw Error("event device not configured");
    const ingress = createRegisteredWakeIngress(e,id=>broker.activeDevices().some(
      d=>d.deviceId===id && d.platform==="macos" && d.projects.some(p=>p.projectId==="connector")));
    const runtime = createOwnerEventRuntime({...ingress.registration, buzz:services.buzz, activeGrant,
      store:new EventLedger(path.join(path.dirname(config.oauthStateFile),"mcp-events-v1.json"))});
    services.detachWake = ingress.registration.bindWake(runtime.onClaimedWake);
    services.events = runtime.events;
    services.observeReply = runtime.onPublishedReply;
    if (e.mode !== "discovery") onNotice = ingress.onNotice;
  }
  if (services.accountProfiles) registerAccountProfileRoutes(app, config, services.accountProfiles);
  // 네이티브 실행제어 라우트: 서비스가 구성된 경우(MCP_EXECUTION_NATIVE)만 등록.
  // telegram 라우트는 stateFile 없이 호출한다(승인 상태는 mcp-server가 이미 설정;
  // 넘기면 first-call-wins로 무음 no-op/재키잉 위험 — approval-http-port.md 참조).
  if (services.agentcoreBroker && services.health && services.circuits && services.approvalBroker && services.executorRegistry && services.universalLedger) {
    const broker = services.agentcoreBroker, approvalBroker = services.approvalBroker;
    registerExecutorRegistryRoutes(app, config, services.executorRegistry);
    registerApprovalRoutes(app, config, approvalBroker, services.executorRegistry,
      () => ({ devices: broker.activeDevices(), managedRoots: executionOptions().managedRoots }));
    registerTelegramTotpRoutes(app, approvalBroker);
    registerBackendHealthRoutes(app, config, services.health, services.circuits);
    configurePrincipalApprovals(broker, approvalBroker);
    registerAgentCoreRoutes(app, config, broker, services.health, services.circuits, (job) => {
      if (job.cokaReleaseApproval) {
        try { approvalBroker.retainReleaseExecutionEvidence(job); }
        catch { console.warn("release audit reconciliation deferred; no replay"); }
      }
      const approvalId = job.nativeRequest?.approvalRequestId;
      if (approvalId) {
        try {
          approvalBroker.retainNativeTerminalReceipt(job);
          reconcileNativeContinuation(approvalBroker, broker, services.universalLedger!, job.subjectId, approvalId);
        } catch { console.warn("terminal task reconciliation deferred; no replay"); }
      }
      if (job.workflowId && (job.status === "cancelled" || (job.workflowAction === "verify" && job.status === "completed" && job.result?.testsPassed !== false && !job.result?.errorCode && !job.result?.deniedActions?.length))) {
        approvalBroker.finishWorkflow(job.subjectId, job.workflowId);
      }
    }, onNotice);
  }
}
