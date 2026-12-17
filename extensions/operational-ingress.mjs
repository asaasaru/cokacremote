/**
 * Coka Next Operational Ingress entrypoint.
 * Wires confined Core (20 tools) + Native Operational Tools (10 tools) + External Plugin Bridge (27+ tools).
 * Zero core source edits or core rebuilds required when plugins change.
 */
import { createHash, randomUUID } from "node:crypto";
import { stat } from "node:fs/promises";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { loadConfig } from "../dist/src/config.js";
import { signLoopbackDelegation } from "../dist/src/auth.js";
import { createMcpServer, createServices } from "../dist/src/mcp-server.js";
import { startOperationalHttpServer } from "../dist/src/http-server.js";
import { assertPrivateReceiptDbPath, ReceiptStore } from "../dist/src/receipt-store.js";
import { NativeReadClient, unpack } from "../dist/src/native-read-client.js";
import { NativeCasClient } from "../dist/src/native-cas-client.js";
import { NativeExecClient } from "../dist/src/native-exec-client.js";
import { registerNativeOperationalTools } from "../dist/extensions/native-operational-tools.js";
import { ExternalPluginManager } from "../dist/extensions/external-plugin-bridge.js";

function stableLocalOperationId(subjectId, projectId, opPayload, idempotencyKey) {
  if (typeof idempotencyKey === "string" && idempotencyKey.length > 0) {
    const hash = createHash("sha256")
      .update(JSON.stringify({ subjectId, projectId, idempotencyKey, opPayload }))
      .digest("hex");
    return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-4${hash.slice(13, 16)}-a${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
  }
  return randomUUID();
}

export async function startOperationalIngress(options = {}) {
  const config = options.config ?? loadConfig();
  const buildTag = options.buildTag ?? process.env.COKA_BUILD_TAG ?? "coka-next-staged";
  const upstreamUrl = new URL(options.upstreamUrl ?? process.env.COKA_UPSTREAM_MCP_URL ?? "http://127.0.0.1:3000/mcp");
  const upstreamToken = options.upstreamToken ?? process.env.COKA_UPSTREAM_AUTH_TOKEN?.trim();
  const catalogPath = options.catalogPath ?? process.env.COKA_NEXT_PLUGIN_CATALOG?.trim();
  const dbPath = assertPrivateReceiptDbPath(
    options.receiptDbPath ?? config.receiptDbPath ?? path.join(process.cwd(), ".coka-next-receipts.sqlite3"),
    config.allowedRoots ?? [config.defaultCwd],
  );
  const receiptStore = new ReceiptStore(dbPath);
  const services = createServices(config);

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
  );

  let lastCatalogMtime = 0;
  const reloadCatalogIfNeeded = async (force = false) => {
    if (!catalogPath) return pluginManager.revision;
    try {
      const info = await stat(catalogPath);
      if (force || info.mtimeMs !== lastCatalogMtime) {
        lastCatalogMtime = info.mtimeMs;
        return await pluginManager.loadCatalogFile(catalogPath);
      }
    } catch (error) {
      if (force) throw error;
    }
    return pluginManager.revision;
  };

  if (catalogPath) {
    try {
      await reloadCatalogIfNeeded(true);
    } catch (error) {
      // Preserve plugin outage isolation at startup: Core 20 + Native 10 stay available even if an external plugin upstream is unauthenticated or offline.
      console.warn(JSON.stringify({ event: "plugin_catalog_deferred", reason: error instanceof Error ? error.message : String(error) }));
    }
  }

  const callUpstreamForCaller = (callerContext) => async ({ name, arguments: args }) => {
    const client = new Client({ name: "coka-next-ingress", version: "1.0.0" });
    const headers = buildUpstreamHeaders(callerContext, upstreamUrl.href, "POST");
    const transport = new StreamableHTTPClientTransport(upstreamUrl, { requestInit: { headers } });
    try {
      await client.connect(transport);
      return await client.callTool({ name, arguments: args });
    } finally {
      await client.close().catch(() => {});
    }
  };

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
    // Also verify whether inputId is already a provider receipt owned by this subject.
    receiptStore.findLocalByProviderReceipt(inputId, subjectId);
    return inputId;
  };

  const createRequestServer = ({ subjectId, bearerToken }) => {
    const call = callUpstreamForCaller({ subjectId, bearerToken });
    const server = createMcpServer(config, services, {
      serverVersion: "1.2.0",
      requireSubjectScope: true,
      registerAdditionalTools: (mcpServer) => {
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

    // Expose external plugin tools alongside the 30 core+native tools on tools/list & tools/call
    // without touching core source files.
    const underlying = server.server;
    const baseHandlers = underlying._requestHandlers;
    const baseListHandler = baseHandlers.get(ListToolsRequestSchema.shape.method.value);
    const baseCallHandler = baseHandlers.get(CallToolRequestSchema.shape.method.value);

    underlying.setRequestHandler(ListToolsRequestSchema, async (req, extra) => {
      await reloadCatalogIfNeeded(false);
      const base = baseListHandler ? await baseListHandler(req, extra) : { tools: [] };
      const pluginTools = pluginManager.listAllTools();
      const seen = new Set(base.tools.map((t) => t.name));
      return {
        ...base,
        tools: [...base.tools, ...pluginTools.filter((t) => !seen.has(t.name))],
      };
    });

    underlying.setRequestHandler(CallToolRequestSchema, async (req, extra) => {
      await reloadCatalogIfNeeded(false);
      const pluginTool = pluginManager.listAllTools().find((t) => t.name === req.params.name);
      if (pluginTool) {
        return pluginManager.callPluginTool(req.params.name, req.params.arguments ?? {}, { subjectId, bearerToken });
      }
      if (!baseCallHandler) throw new Error(`Unknown tool: ${req.params.name}`);
      return baseCallHandler(req, extra);
    });

    return server;
  };

  const running = await startOperationalHttpServer(config, services, {
    buildTag,
    createRequestServer,
    healthExtra: () => ({
      pluginRevision: pluginManager.revision,
      plugins: pluginManager.listPlugins(),
      unresolvedReceipts: receiptStore.listUnresolved(20).length,
    }),
  });

  const onSighup = () => {
    void reloadCatalogIfNeeded(true).catch((error) => {
      console.error("Plugin catalog reload failed:", error instanceof Error ? error.message : String(error));
    });
  };
  if (process.platform !== "win32") process.on("SIGHUP", onSighup);

  return {
    httpServer: running.httpServer,
    receiptStore,
    pluginManager,
    reloadPlugins: () => reloadCatalogIfNeeded(true),
    close: async () => {
      if (process.platform !== "win32") process.off("SIGHUP", onSighup);
      await running.close();
      await pluginManager.close();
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
