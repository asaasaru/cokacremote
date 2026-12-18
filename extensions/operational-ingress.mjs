/**
 * Coka Next Operational Ingress entrypoint.
 * Wires confined Core (20 tools) + Native Operational Tools (10 tools) + External Plugin Bridge (27+ tools).
 * Zero core source edits or core rebuilds required when plugins change.
 */
import { createHash, randomUUID } from "node:crypto";
import { stat } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { loadRuntimeConfig } from "../dist/extensions/runtime/config.js";
import { signLoopbackDelegation } from "../dist/src/auth.js";
import { createMcpServer } from "../dist/src/mcp-server.js";
import { startOperationalHttpServer } from "../dist/src/http-server.js";
import { assertPrivateReceiptDbPath, ReceiptStore } from "../dist/src/receipt-store.js";
import { NativeReadClient, unpack } from "../dist/src/native-read-client.js";
import { NativeCasClient } from "../dist/src/native-cas-client.js";
import { NativeExecClient } from "../dist/src/native-exec-client.js";
import { registerNativeOperationalTools } from "../dist/extensions/native-operational-tools.js";
import { AccountProfiles, registerAccountTools } from "../dist/extensions/runtime/account-profiles.js";
import { createRuntimeServices, registerRuntimeTools, registerRuntimeRoutes } from "../dist/extensions/runtime/index.js";
import { ExternalPluginManager, UpstreamClientPool } from "../dist/extensions/external-plugin-bridge.js";

const DEFAULT_RECEIPT_RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
const GC_INTERVAL_MS = 6 * 60 * 60 * 1000;

function stableLocalOperationId(subjectId, projectId, opPayload, idempotencyKey) {
  if (typeof idempotencyKey === "string" && idempotencyKey.length > 0) {
    const hash = createHash("sha256")
      .update(JSON.stringify({ subjectId, projectId, idempotencyKey, opPayload }))
      .digest("hex");
    return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
  }
  return randomUUID();
}

function mapUpstreamStatusToReceiptState(status) {
  if (status === "completed" || status === "succeeded") return "succeeded";
  if (status === "failed" || status === "cancelled" || status === "canceled" || status === "denied") return "failed";
  if (status === "running") return "running";
  return undefined;
}

export async function startOperationalIngress(options = {}) {
  const config = options.config ?? loadRuntimeConfig();
  const buildTag = options.buildTag ?? process.env.COKA_BUILD_TAG ?? "coka-next-staged";
  const upstreamUrl = new URL(options.upstreamUrl ?? process.env.COKA_UPSTREAM_MCP_URL ?? "http://127.0.0.1:3000/mcp");
  const upstreamToken = options.upstreamToken ?? process.env.COKA_UPSTREAM_AUTH_TOKEN?.trim();
  const catalogPath = options.catalogPath ?? process.env.COKA_NEXT_PLUGIN_CATALOG?.trim();
  const receiptRetentionMs = Number(options.receiptRetentionMs ?? process.env.COKA_RECEIPT_RETENTION_MS ?? DEFAULT_RECEIPT_RETENTION_MS);
  const dbPath = assertPrivateReceiptDbPath(
    options.receiptDbPath ?? config.receiptDbPath ?? path.join(process.cwd(), ".coka-next-receipts.sqlite3"),
    config.allowedRoots ?? [config.defaultCwd],
  );
  const receiptStore = new ReceiptStore(dbPath);
  const accountProfiles = new AccountProfiles(
    options.accountProfilesFile ?? process.env.COKA_ACCOUNT_PROFILES_FILE?.trim() ?? path.join(path.dirname(config.oauthStateFile), "account-profiles.json"),
  );
  const services = createRuntimeServices(config, accountProfiles);
  const upstreamPool = new UpstreamClientPool();
  let reconciledCount = 0;

  const buildUpstreamHeaders = (callerContext, targetUrl, method = "POST") => {
    const parsed = new URL(targetUrl);
    const headers = {};
    if (upstreamToken) {
      headers.authorization = `Bearer ${upstreamToken}`;
      if (config.delegationKey && callerContext.subjectId) {
        const ts = Date.now();
        headers["x-coka-delegation-subject"] = callerContext.subjectId;
        headers["x-coka-delegation-ts"] = String(ts);
        headers["x-coka-delegation-sig"] = signLoopbackDelegation(
          config.delegationKey,
          callerContext.subjectId,
          ts,
          method,
          parsed.pathname,
        );
      }
    } else if (callerContext.bearerToken) {
      headers.authorization = `Bearer ${callerContext.bearerToken}`;
    }
    return headers;
  };

  const discoverHeaders = upstreamToken ? { authorization: `Bearer ${upstreamToken}` } : options.discoveryHeaders;
  const pluginManager = new ExternalPluginManager(
    async ({ url, method }) => buildUpstreamHeaders({ subjectId: options.discoverySubjectId ?? "" }, url, method),
    discoverHeaders,
    upstreamPool,
  );

  let lastCatalogMtime = -1;
  let lastCatalogAttemptAt = 0;
  const reloadCatalogIfNeeded = async (force = false, allowDeferredHttp = !force) => {
    if (!catalogPath) return pluginManager.revision;
    const now = Date.now();
    if (!force && now - lastCatalogAttemptAt < 3_000 && lastCatalogMtime >= 0) {
      return pluginManager.revision;
    }
    lastCatalogAttemptAt = now;
    try {
      const info = await stat(catalogPath);
      if (force || info.mtimeMs !== lastCatalogMtime) {
        const rev = await pluginManager.loadCatalogFile(catalogPath, { allowDeferredHttp });
        lastCatalogMtime = info.mtimeMs;
        return rev;
      }
    } catch (error) {
      if (force) throw error;
    }
    return pluginManager.revision;
  };

  if (catalogPath) {
    try {
      await reloadCatalogIfNeeded(true, true);
    } catch (error) {
      console.warn(JSON.stringify({ event: "plugin_catalog_deferred", reason: error instanceof Error ? error.message : String(error) }));
    }
  }

  const callUpstreamForCaller = (callerContext) => async ({ name, arguments: args }) => {
    const headers = buildUpstreamHeaders(callerContext, upstreamUrl.href, "POST");
    return upstreamPool.withClient(upstreamUrl.href, callerContext.subjectId || "anonymous", headers, (client) =>
      client.callTool({ name, arguments: args }),
    );
  };

  const reconcileUnresolvedReceipts = async () => {
    if (!upstreamToken && !config.delegationKey) return 0;
    const unresolved = receiptStore.listUnresolved(50);
    let updated = 0;
    for (const rec of unresolved) {
      if (!rec.providerReceipt) continue;
      try {
        const call = callUpstreamForCaller({ subjectId: rec.subject });
        const statusRes = unpack(await call({ name: "execution_status", arguments: { requestId: rec.providerReceipt, responseDetail: "minimal" } }));
        const upstreamStatus = statusRes?.request?.status ?? statusRes?.status;
        const mapped = mapUpstreamStatusToReceiptState(upstreamStatus);
        if (mapped && mapped !== rec.state) {
          receiptStore.transition(
            { requestId: rec.requestId, digest: rec.digest, subject: rec.subject, device: rec.device },
            rec.revision,
            mapped,
          );
          updated += 1;
        }
      } catch {
        // Non-blocking best-effort reconciliation; leave unresolved for caller status check.
      }
    }
    reconciledCount += updated;
    return updated;
  };

  // Run initial terminal receipt GC and periodic 6h GC without blocking startup or caller turns.
  if (Number.isFinite(receiptRetentionMs) && receiptRetentionMs > 0) {
    receiptStore.pruneTerminalBefore(Date.now() - receiptRetentionMs);
  }
  const gcTimer = setInterval(() => {
    if (Number.isFinite(receiptRetentionMs) && receiptRetentionMs > 0) {
      receiptStore.pruneTerminalBefore(Date.now() - receiptRetentionMs);
    }
  }, GC_INTERVAL_MS);
  gcTimer.unref?.();

  // Fire-and-forget startup reconciliation for any in-flight receipts from a prior process crash.
  void reconcileUnresolvedReceipts().catch(() => {});

  const resolveUpstreamContext = async (call, subjectId, projectId, request) => {
    const pre = unpack(await call({ name: "execution_preflight", arguments: { projectId, ...(request ? { request } : {}) } }));
    if (pre.decision !== "ALLOW" || typeof pre.deviceId !== "string" || !pre.deviceId) {
      return { admitted: false, preflight: pre };
    }
    return {
      admitted: true,
      preflight: pre,
      context: { projectId: typeof pre.projectId === "string" ? pre.projectId : projectId, deviceId: pre.deviceId, subjectId },
    };
  };

  const resolveProviderRequestId = (inputId, subjectId) => {
    if (!inputId) return undefined;
    const bound = receiptStore.providerReceiptForSubject(inputId, subjectId);
    if (bound) return bound;
    receiptStore.findLocalByProviderReceipt(inputId, subjectId);
    return inputId;
  };

  const createRequestServer = ({ subjectId, bearerToken }) => {
    const call = callUpstreamForCaller({ subjectId, bearerToken });
    const server = createMcpServer(config, services, {
      serverVersion: "1.2.0",
      requireSubjectScope: true,
      registerAdditionalTools: (mcpServer) => {
        registerRuntimeTools(mcpServer, config, services);
        registerAccountTools(mcpServer, config, accountProfiles);
        // 네이티브 실행제어 모드에서는 execution-tools가 같은 이름(host_request 등)을
        // 직접 등록하므로 upstream 프록시판 Native Operational Tools를 건너뛴다.
        if (config.executionNativeEnabled) return;
        registerNativeOperationalTools(mcpServer, {
          async preflight(args) {
            return unpack(await call({ name: "execution_preflight", arguments: args }));
          },
          async hostRequest(args) {
            const projectId = String(args.projectId ?? "");
            const req = args.request;
            if (!req || typeof req !== "object") throw new Error("request is required");
            const op = req.op;
            if (["stat", "read", "list_dir", "batch"].includes(op)) {
              const resolved = await resolveUpstreamContext(call, subjectId, projectId, req);
              if (!resolved.admitted) return { kind: "not-admitted", category: "provider_denial", ...resolved.preflight, automaticReplay: false };
              return new NativeReadClient(call, resolved.context).submit(req);
            }
            const resolved = await resolveUpstreamContext(call, subjectId, projectId, req);
            if (!resolved.admitted) return { kind: "not-admitted", category: "provider_denial", ...resolved.preflight, automaticReplay: false };
            const localId = stableLocalOperationId(subjectId, projectId, req, args.idempotencyKey);
            const reservation = { store: receiptStore, requestId: localId };
            const outcome = ["exec", "pipeline"].includes(op)
              ? await new NativeExecClient(call, resolved.context).submit(req, reservation)
              : await new NativeCasClient(call, resolved.context).submit(req, reservation);
            return { localReceiptId: localId, ...outcome };
          },
          async fileRead(args) {
            const projectId = String(args.projectId ?? "");
            const op = args.operation === "stat" ? "stat" : "read";
            const req = {
              op,
              path: String(args.path ?? ""),
              ...(args.offset !== undefined ? { offset: args.offset } : {}),
              ...(args.maxBytes !== undefined ? { maxBytes: args.maxBytes } : {}),
            };
            const resolved = await resolveUpstreamContext(call, subjectId, projectId, req);
            if (!resolved.admitted) return { kind: "not-admitted", category: "provider_denial", ...resolved.preflight, automaticReplay: false };
            return new NativeReadClient(call, resolved.context).submit(req);
          },
          async fileWriteCas(args) {
            const projectId = String(args.projectId ?? "");
            const req = {
              op: "write",
              path: String(args.path ?? ""),
              content: String(args.content ?? ""),
              expectedSha256: String(args.expectedSha256 ?? ""),
              ...(args.createParents !== undefined ? { createParents: args.createParents } : {}),
              ...(args.approvalRequestId !== undefined ? { approvalRequestId: args.approvalRequestId } : {}),
            };
            const resolved = await resolveUpstreamContext(call, subjectId, projectId, req);
            if (!resolved.admitted) return { kind: "not-admitted", category: "provider_denial", ...resolved.preflight, automaticReplay: false };
            const localId = stableLocalOperationId(subjectId, projectId, req, args.idempotencyKey);
            const outcome = await new NativeCasClient(call, resolved.context).submit(req, { store: receiptStore, requestId: localId });
            return { localReceiptId: localId, ...outcome };
          },
          async filePatchCas(args) {
            const projectId = String(args.projectId ?? "");
            const req = {
              op: "patch",
              path: String(args.path ?? ""),
              target: String(args.target ?? ""),
              replacement: String(args.replacement ?? ""),
              expectedSha256: String(args.expectedSha256 ?? ""),
              ...(args.replaceAll !== undefined ? { replaceAll: args.replaceAll } : {}),
              ...(args.approvalRequestId !== undefined ? { approvalRequestId: args.approvalRequestId } : {}),
            };
            const resolved = await resolveUpstreamContext(call, subjectId, projectId, req);
            if (!resolved.admitted) return { kind: "not-admitted", category: "provider_denial", ...resolved.preflight, automaticReplay: false };
            const localId = stableLocalOperationId(subjectId, projectId, req, args.idempotencyKey);
            const outcome = await new NativeCasClient(call, resolved.context).submit(req, { store: receiptStore, requestId: localId });
            return { localReceiptId: localId, ...outcome };
          },
          async cancel(requestId) {
            const providerId = resolveProviderRequestId(requestId, subjectId);
            return unpack(await call({ name: "host_cancel", arguments: { requestId: providerId } }));
          },
          async wait(requestId, waitMs = 45000, responseDetail) {
            const providerId = resolveProviderRequestId(requestId, subjectId);
            return unpack(await call({ name: "execution_wait", arguments: { requestId: providerId, waitMs, ...(responseDetail ? { responseDetail } : {}) } }));
          },
          async status(args) {
            const providerId = resolveProviderRequestId(args.requestId, subjectId);
            return unpack(await call({ name: "execution_status", arguments: { ...(providerId ? { requestId: providerId } : {}), ...(args.taskId ? { taskId: args.taskId } : {}), ...(args.responseDetail ? { responseDetail: args.responseDetail } : {}) } }));
          },
          async result(args) {
            const providerId = resolveProviderRequestId(args.requestId, subjectId);
            return unpack(await call({ name: "execution_result", arguments: { ...(providerId ? { requestId: providerId } : {}), ...(args.taskId ? { taskId: args.taskId } : {}), ...(args.responseDetail ? { responseDetail: args.responseDetail } : {}) } }));
          },
          async verify(args) {
            const providerId = resolveProviderRequestId(args.verificationRequestId, subjectId);
            return unpack(await call({ name: "execution_verify", arguments: { ...args, ...(providerId ? { verificationRequestId: providerId } : {}) } }));
          },
        });
      },
    });

    const underlying = server.server;
    const baseHandlers = underlying._requestHandlers;
    const baseListHandler = baseHandlers.get(ListToolsRequestSchema.shape.method.value);
    const baseCallHandler = baseHandlers.get(CallToolRequestSchema.shape.method.value);

    underlying.setRequestHandler(ListToolsRequestSchema, async (req, extra) => {
      await reloadCatalogIfNeeded(false, true);
      if (pluginManager.listPendingPlugins().length > 0) {
        await pluginManager.ensurePendingDiscovered({ subjectId, bearerToken });
      }
      const base = baseListHandler ? await baseListHandler(req, extra) : { tools: [] };
      const pluginTools = pluginManager.listAllTools();
      const seen = new Set(base.tools.map((t) => t.name));
      return {
        ...base,
        tools: [...base.tools, ...pluginTools.filter((t) => !seen.has(t.name))],
      };
    });

    underlying.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
      await reloadCatalogIfNeeded(false, true);
      if (pluginManager.listPendingPlugins().length > 0) {
        await pluginManager.ensurePendingDiscovered({ subjectId, bearerToken });
      }
      // The registered local descriptor is the authoritative dispatch target.
      // A stale or newly added plugin must never shadow a protected native tool.
      const base = baseListHandler ? await baseListHandler({method:"tools/list",params:{}}, extra) : {tools:[]};
      const local = base.tools.some(t => t.name === req.params.name);
      const pluginTool = !local && pluginManager.listAllTools().find((t) => t.name === req.params.name);
      if (pluginTool) {
        return pluginManager.callPluginTool(req.params.name, req.params.arguments ?? {}, { subjectId, bearerToken });
      }
      if (!baseCallHandler) throw new Error(`Unknown tool: ${req.params.name}`);
      return baseCallHandler(req, extra);
    });

    return server;
  };

  // Worker polling (/internal/agentcore/*) and operator approval pages
  // (/approvals/*, broken 404 since public cutover) are owned by the ingress so the
  // public route no longer needs a split to the legacy engine. Until the
  // broker modules are ported, requests are forwarded to the internal
  // backend (loopback only by default); device-key auth stays end-to-end.
  const internalBackend = new URL(options.internalBackendUrl ?? process.env.COKA_INTERNAL_BACKEND_URL ?? "http://127.0.0.1:3000");
  // MCP_EXECUTION_NATIVE=true면 /internal·/approvals를 신 엔진 라우트(http-server)가
  // 직접 처리하므로 구 엔진 포워딩을 끈다. 단일 writer 컷오버와 같은 단계에서 켠다.
  const executionNative = config.executionNativeEnabled === true;
  const internalHandler = executionNative ? undefined : async (request, response) => {
    const target = new URL(request.originalUrl, internalBackend);
    const headers = {};
    for (const [name, value] of Object.entries(request.headers)) {
      if (["host", "connection", "content-length"].includes(name)) continue;
      if (value !== undefined) headers[name] = value;
    }
    let body;
    if (!["GET", "HEAD"].includes(request.method)) {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      body = Buffer.concat(chunks);
      if (body.length > 0) headers["content-length"] = String(body.length);
    }
    let upstream;
    try {
      upstream = await fetch(target, { method: request.method, headers, body, redirect: "manual" });
    } catch {
      response.status(502).json({ error: "internal_backend_unavailable" });
      return true;
    }
    response.status(upstream.status);
    upstream.headers.forEach((value, name) => {
      if (!["connection", "transfer-encoding", "content-length"].includes(name)) response.set(name, value);
    });
    const payload = Buffer.from(await upstream.arrayBuffer());
    if (payload.length > 0) response.send(payload); else response.end();
    return true;
  };

  const running = await startOperationalHttpServer(config, services, {
    buildTag,
    createRequestServer,
    internalHandler,
    registerRoutes: (app, activeGrant) => registerRuntimeRoutes(app, config, services, activeGrant),
    healthExtra: () => ({
      historicalExpiredGrants: services.approvalBroker?.historicalExpiredGrantCount() ?? 0,
      approvalPersistence: config.approvalNativeEnabled || config.executionNativeEnabled ? "verified" : "disabled",
      buzzEventsRegistered: Boolean(services.events),
      pluginRevision: pluginManager.revision,
      plugins: pluginManager.listPlugins(),
      pendingPlugins: pluginManager.listPendingPlugins(),
      upstreamPoolSize: upstreamPool.size,
      unresolvedReceipts: receiptStore.listUnresolved(20).length,
      reconciledReceipts: reconciledCount,
    }),
  });

  const onSighup = () => {
    void reloadCatalogIfNeeded(true, false).catch((error) => {
      console.error("Plugin catalog reload failed:", error instanceof Error ? error.message : String(error));
    });
  };
  if (process.platform !== "win32") process.on("SIGHUP", onSighup);

  return {
    httpServer: running.httpServer,
    receiptStore,
    pluginManager,
    upstreamPool,
    reloadPlugins: () => reloadCatalogIfNeeded(true, false),
    reconcileUnresolvedReceipts,
    close: async () => {
      clearInterval(gcTimer);
      if (process.platform !== "win32") process.off("SIGHUP", onSighup);
      services.detachWake?.();
      await running.close();
      await pluginManager.close();
      await upstreamPool.close();
      receiptStore.close();
    },
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const ingress = await startOperationalIngress();
  const addr = ingress.httpServer.address();
  console.log(JSON.stringify({ event: "coka_next_operational_ingress_ready", address: addr, plugins: ingress.pluginManager.listPlugins() }));
  const shutdown = async () => {
    await ingress.close();
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown());
  process.once("SIGTERM", () => void shutdown());
}
