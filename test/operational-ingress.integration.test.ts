import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import * as z from "zod";
import { loadConfig } from "../src/config.js";
import { verifyLoopbackDelegation } from "../src/auth.js";

// @ts-expect-error standalone JS entrypoint tested end-to-end
import { startOperationalIngress } from "../extensions/operational-ingress.mjs";

const EXTERNAL_27 = [
  "account_register", "account_status",
  "buzz_send", "buzz_receive", "buzz_wait", "buzz_reply", "buzz_status",
  "request_capability", "approval_status", "approval_wait", "approval_events", "approval_ack", "approval_resume", "revoke_capability",
  "execution_options", "execution_route", "execution_request", "execution_recovery",
  "executor_register", "executor_status", "executor_capabilities", "execution_approve", "execution_resume", "execution_cancel", "executor_revoke",
  "execution_build_deploy", "coka_client_update",
];

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!().catch(() => {});
  while (tempDirs.length) rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

function sha(s: string) {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

async function startMockUpstream(delegationKey: string) {
  let mutationCount = 0;
  let pluginDown = false;
  const receipts = new Map<string, Record<string, unknown>>();
  const app = express();
  app.use(express.json());
  app.post("/mcp", async (req, res) => {
    const delegated = verifyLoopbackDelegation(req, delegationKey);
    const bearer = req.header("authorization") === "Bearer static-test-token-for-ingress-123456";
    if (!delegated && !bearer) {
      res.status(401).json({ error: "unauthorized" });
      return;
    }
    const subjectId = delegated
      ? String(delegated.extra?.connectionSubject ?? delegated.clientId)
      : "static:" + sha("static-test-token-for-ingress-123456").slice(0, 24);
    const server = new McpServer({ name: "mock-upstream", version: "1.2.0" });
    server.registerTool("execution_preflight", { inputSchema: { projectId: z.string(), request: z.any().optional() } }, async ({ projectId }) => ({
      content: [{ type: "text", text: JSON.stringify({ decision: "ALLOW", projectId, deviceId: "vicMac.local" }) }],
    }));
    server.registerTool("host_request", { inputSchema: { projectId: z.string(), request: z.any() } }, async ({ projectId, request }) => {
      mutationCount += 1;
      const id = `99999999-9999-4999-8999-${String(mutationCount).padStart(12, "0")}`;
      receipts.set(id, {
        requestId: id, subjectId, deviceId: "vicMac.local", projectId,
        backend: "agentcore.native", capability: request.op === "exec" ? "host.exec" : "host.write",
        status: "completed", nativeRequest: request, actionDigest: sha(JSON.stringify(request)),
        result: { testsPassed: true, output: JSON.stringify({ created: true, path: request.path ?? "x" }) },
      });
      return { content: [{ type: "text", text: JSON.stringify({ transportRequestId: id }) }] };
    });
    server.registerTool("execution_status", { inputSchema: { requestId: z.string().optional(), responseDetail: z.string().optional() } }, async ({ requestId }) => {
      const rec = requestId ? receipts.get(requestId) : undefined;
      if (!rec || rec.subjectId !== subjectId) throw new Error("Unknown execution request");
      return { content: [{ type: "text", text: JSON.stringify({ completionScope: "operation", request: rec }) }] };
    });
    for (const ext of EXTERNAL_27) {
      server.registerTool(ext, { inputSchema: {} }, async () => {
        if (pluginDown) throw new Error("upstream plugin down");
        return { content: [{ type: "text", text: JSON.stringify({ ok: true, tool: ext, subjectId }) }] };
      });
    }
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  });
  const httpServer = createServer(app);
  await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
  const port = (httpServer.address() as { port: number }).port;
  cleanups.push(() => new Promise<void>((resolve) => httpServer.close(() => resolve())));
  return {
    url: `http://127.0.0.1:${port}/mcp`,
    getMutationCount: () => mutationCount,
    setPluginDown: (down: boolean) => { pluginDown = down; },
  };
}

function firstText(res: unknown): Record<string, unknown> {
  const parts = (res as { content: Array<{ text: string }> }).content;
  return JSON.parse(parts[0]!.text) as Record<string, unknown>;
}

describe("Operational Ingress 57-tool, isolation, hot-reload & recovery integration", () => {
  it("exposes all 57 tools, isolates subjects/plugins, hot-reloads without restart, and recovers receipts", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "coka-op-ws-"));
    const priv = mkdtempSync(path.join(os.tmpdir(), "coka-op-priv-"));
    tempDirs.push(ws, priv);
    const delegationKey = "0123456789abcdef0123456789abcdef";
    const upstream = await startMockUpstream(delegationKey);
    const catalogPath = path.join(priv, "catalog.json");
    writeFileSync(catalogPath, JSON.stringify({
      version: 1,
      plugins: [
        { id: "coka-ext", version: "1.2.0", enabled: true, transport: "http", url: upstream.url, tools: EXTERNAL_27 },
      ],
    }));
    const oauthStateFile = path.join(priv, "oauth-state.json");
    const dbPath = path.join(priv, "receipts.sqlite3");
    const baseConfig = loadConfig({
      MCP_HOST: "127.0.0.1",
      MCP_PORT: "3000",
      MCP_AUTH_TOKEN: "static-test-token-for-ingress-123456",
      MCP_ALLOWED_ROOTS: ws,
      MCP_DEFAULT_CWD: ws,
      MCP_DELEGATION_SHARED_KEY: delegationKey,
      MCP_RECEIPT_DB_PATH: dbPath,
      MCP_OAUTH_STATE_FILE: oauthStateFile,
    }, ws);
    const config = { ...baseConfig, port: 0 };

    const startIngress = async () => startOperationalIngress({
      config,
      buildTag: "coka-next-test",
      upstreamUrl: upstream.url,
      upstreamToken: "static-test-token-for-ingress-123456",
      discoverySubjectId: "static:" + sha("static-test-token-for-ingress-123456").slice(0, 24),
      catalogPath,
      receiptDbPath: dbPath,
    });

    let ingress = await startIngress();
    cleanups.push(() => ingress.close());
    const boundPort = (ingress.httpServer.address() as { port: number }).port;
    const ingressUrl = new URL(`http://127.0.0.1:${boundPort}/mcp`);

    const client = new Client({ name: "test-client", version: "1.0.0" });
    await client.connect(new StreamableHTTPClientTransport(ingressUrl, {
      requestInit: { headers: { authorization: "Bearer static-test-token-for-ingress-123456" } },
    }));
    const listed = await client.listTools();
    expect(listed.tools).toHaveLength(57);

    // Execute idempotent mkdir twice -> only 1 upstream mutation
    const first = await client.callTool({
      name: "host_request",
      arguments: { projectId: "connector", idempotencyKey: "k-1", request: { op: "mkdir", path: "sub" } },
    });
    const firstData = firstText(first);
    expect(firstData.kind).toBe("verified-mutation");
    expect(upstream.getMutationCount()).toBe(1);

    const second = await client.callTool({
      name: "host_request",
      arguments: { projectId: "connector", idempotencyKey: "k-1", request: { op: "mkdir", path: "sub" } },
    });
    const secondData = firstText(second);
    expect(secondData.transportRequestId).toBe(firstData.transportRequestId);
    expect(upstream.getMutationCount()).toBe(1);

    // Hot-remove external plugin without restarting server -> 30 tools
    writeFileSync(catalogPath, JSON.stringify({ version: 1, plugins: [] }));
    await ingress.reloadPlugins();
    expect((await client.listTools()).tools).toHaveLength(30);

    // Hot-restore external plugin -> 57 tools
    writeFileSync(catalogPath, JSON.stringify({
      version: 1,
      plugins: [{ id: "coka-ext", version: "1.2.0", enabled: true, transport: "http", url: upstream.url, tools: EXTERNAL_27 }],
    }));
    await ingress.reloadPlugins();
    expect((await client.listTools()).tools).toHaveLength(57);

    // Plugin outage isolation: external tool fails cleanly, Core tool still works
    upstream.setPluginDown(true);
    const extFail = await client.callTool({ name: "buzz_status", arguments: {} });
    expect(extFail.isError).toBe(true);
    const coreWrite = await client.callTool({ name: "write_file", arguments: { path: "hello.txt", content: "ok" } });
    expect(coreWrite.isError).not.toBe(true);

    // Restart recovery: close & reopen on same private ReceiptStore -> still 1 mutation
    await client.close();
    await ingress.close();
    ingress = await startIngress();
    const restartedPort = (ingress.httpServer.address() as { port: number }).port;
    const client2 = new Client({ name: "test-client-2", version: "1.0.0" });
    await client2.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${restartedPort}/mcp`), {
      requestInit: { headers: { authorization: "Bearer static-test-token-for-ingress-123456" } },
    }));
    const third = await client2.callTool({
      name: "host_request",
      arguments: { projectId: "connector", idempotencyKey: "k-1", request: { op: "mkdir", path: "sub" } },
    });
    expect(firstText(third).transportRequestId).toBe(firstData.transportRequestId);
    expect(upstream.getMutationCount()).toBe(1);
    await client2.close();
  });
});
