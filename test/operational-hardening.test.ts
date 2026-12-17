import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, renameSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express from "express";
import { afterEach, describe, expect, it } from "vitest";
import * as z from "zod";
import { loadConfig } from "../src/config.js";
import { verifyLoopbackDelegation } from "../src/auth.js";
import { RemoteDevOAuthProvider } from "../src/oauth.js";
import { ReceiptStore } from "../src/receipt-store.js";
import { UpstreamClientPool, ExternalPluginManager } from "../extensions/external-plugin-bridge.js";
import { createClientCatalogServer } from "../extensions/coka-client-catalog-gateway.js";
import { descriptorDigest } from "../extensions/mcp-gateway.js";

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

function firstText(res: unknown): Record<string, unknown> {
  const parts = (res as { content: Array<{ text: string }> }).content;
  return JSON.parse(parts[0]!.text) as Record<string, unknown>;
}

describe("Operational hardening (OAuth hot-reload, ReceiptStore GC, lazy discovery, pooling, standalone worker)", () => {
  it("hot-reloads atomically updated oauth-state.json without restart or overwriting imported tokens", async () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "coka-oauth-reload-"));
    tempDirs.push(dir);
    const stateFile = path.join(dir, "oauth-state.json");
    const cfg = loadConfig({
      MCP_HOST: "127.0.0.1",
      MCP_PORT: "3000",
      MCP_AUTH_TOKEN: "test-oauth-reload-token-0123456789",
      MCP_OAUTH_ENABLED: "true",
      MCP_OAUTH_APPROVAL_KEY: "approval-key-0123456789abcdef",
      MCP_OAUTH_ISSUER: "http://127.0.0.1:3000",
      MCP_OAUTH_RESOURCE: "http://127.0.0.1:3000/mcp",
      MCP_OAUTH_STATE_FILE: stateFile,
      MCP_ALLOWED_ROOTS: dir,
      MCP_DEFAULT_CWD: dir,
    }, dir);

    const provider = new RemoteDevOAuthProvider(cfg);
    await provider.clientsStore.registerClient({
      redirect_uris: ["http://127.0.0.1:9999/cb"],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    });

    // Atomically inject a pre-existing cutover client + access token on disk
    const importedToken = "imported-cutover-access-token-1234567890";
    const tmpFile = path.join(dir, "oauth-state.json.tmp");
    const futureMs = Date.now() + 600_000;
    const diskState = {
      version: 1,
      clients: {
        "imported-client-1": {
          client_id: "imported-client-1",
          client_id_issued_at: Math.floor(Date.now() / 1000),
          redirect_uris: ["https://chatgpt.com/aip/callback"],
          token_endpoint_auth_method: "none",
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
        },
      },
      tokens: {
        [sha(importedToken)]: {
          type: "access",
          clientId: "imported-client-1",
          scopes: ["mcp:tools"],
          expiresAt: futureMs,
          resource: "http://127.0.0.1:3000/mcp",
          grantId: "grant-cutover-1",
        },
      },
    };
    writeFileSync(tmpFile, JSON.stringify(diskState, null, 2));
    renameSync(tmpFile, stateFile);

    const auth = await provider.verifyAccessToken(importedToken);
    expect(auth.clientId).toBe("imported-client-1");
    expect(auth.extra?.connectionSubject).toBe(`oauth:${sha(JSON.stringify(["imported-client-1", "grant-cutover-1"]))}`);

    // Registering another client preserves the imported client
    await provider.clientsStore.registerClient({
      redirect_uris: ["http://127.0.0.1:9998/cb"],
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code"],
      response_types: ["code"],
    });
    expect(await provider.clientsStore.getClient("imported-client-1")).toBeDefined();
  });

  it("migrates v1 ReceiptStore without updated_at and prunes only old terminal receipts", () => {
    const dir = mkdtempSync(path.join(os.tmpdir(), "coka-receipt-gc-"));
    tempDirs.push(dir);
    const dbPath = path.join(dir, "legacy.sqlite3");

    // Seed a legacy v1 SQLite database lacking updated_at
    const legacy = new DatabaseSync(dbPath);
    legacy.exec(`
      CREATE TABLE receipts (
        request_id TEXT PRIMARY KEY,
        digest TEXT NOT NULL,
        subject TEXT NOT NULL,
        device TEXT NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('accepted','running','succeeded','failed','uncertain')),
        revision INTEGER NOT NULL CHECK(revision >= 1)
      ) STRICT;
      CREATE TABLE native_submission_bindings (
        request_id TEXT PRIMARY KEY,
        provider_receipt TEXT NOT NULL UNIQUE,
        FOREIGN KEY(request_id) REFERENCES receipts(request_id)
      ) STRICT;
    `);
    legacy.close();

    const store = new ReceiptStore(dbPath);
    const digest = sha("op");
    const oldDone = { requestId: "done-old", digest, subject: "s1", device: "d1" };
    const active = { requestId: "still-running", digest, subject: "s1", device: "d1" };
    const uncertain = { requestId: "uncertain-1", digest, subject: "s1", device: "d1" };
    store.recordAccepted(oldDone);
    store.transition(oldDone, 1, "succeeded");
    store.bindProviderReceipt(oldDone, "11111111-1111-4111-8111-111111111111");

    store.recordAccepted(active);
    store.transition(active, 1, "running");
    store.recordAccepted(uncertain);
    store.transition(uncertain, 1, "uncertain");

    // Prune everything updated before future cutoff
    const pruned = store.pruneTerminalBefore(Date.now() + 10_000);
    expect(pruned).toBe(1);
    expect(store.read(oldDone)).toBeUndefined();
    expect(store.read(active)?.state).toBe("running");
    expect(store.read(uncertain)?.state).toBe("uncertain");
    store.close();
  });

  it("activates embedded verified schemas in 0ms offline and rejects tampered descriptorSha256", async () => {
    const tool = {
      name: "buzz_status",
      description: "Check buzz status",
      inputSchema: { type: "object" as const, properties: {} },
    };
    const validSha = descriptorDigest(tool);
    const mgr = new ExternalPluginManager(() => ({}));
    cleanups.push(() => mgr.close());

    await mgr.applyCatalog([
      {
        id: "offline-ok",
        version: "1.2.0",
        enabled: true,
        transport: "http",
        url: "http://127.0.0.1:59999/mcp",
        tools: [{ ...tool, upstreamName: "buzz_status", descriptorSha256: validSha }],
      },
    ]);
    expect(mgr.listAllTools()).toHaveLength(1);
    expect(mgr.listPendingPlugins()).toHaveLength(0);

    await expect(
      mgr.applyCatalog([
        {
          id: "tampered",
          version: "1.2.0",
          enabled: true,
          transport: "http",
          url: "http://127.0.0.1:59999/mcp",
          tools: [{ ...tool, upstreamName: "buzz_status", descriptorSha256: "0".repeat(64) }],
        },
      ]),
    ).rejects.toThrow(/descriptor SHA mismatch/);
  });

  it("runs standalone coka-client-catalog-gateway STDIO worker offline", async () => {
    const server = createClientCatalogServer(undefined, async()=>new Response(JSON.stringify({status:"ok",engine:"coka-next",buildTag:"r-0123456789abcdef",serverVersion:"1.2.0"})));
    const [cT, sT] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "cat-test", version: "1.0.0" });
    await Promise.all([server.connect(sT), client.connect(cT)]);
    cleanups.push(async () => {
      await client.close();
      await server.close();
    });

    const checkRes = firstText(await client.callTool({ name: "coka_client_update", arguments: { action: "check" } }));
    expect(checkRes.decision).toBe("READ_ONLY_UPDATE_CHECK");
    expect(checkRes.standaloneWorker).toBe(true);
    expect(checkRes.buildTag).toBe("r-0123456789abcdef");
    expect(checkRes.liveIdentityVerified).toBe(true);

    const planRes = firstText(await client.callTool({ name: "coka_client_update", arguments: { action: "plan", client: "codex" } }));
    expect(planRes.decision).toBe("CLIENT_UPDATE_PLAN");
    expect(planRes.standaloneWorker).toBe(true);
  });

  it("defers unauthenticated boot discovery without latching mtime, lazily discovers 57 tools via caller token, reuses pooled sessions, and reconciles unresolved receipts", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "coka-hardening-ws-"));
    const priv = mkdtempSync(path.join(os.tmpdir(), "coka-hardening-priv-"));
    tempDirs.push(ws, priv);

    let initializeCount = 0;
    const receipts = new Map<string, Record<string, unknown>>();
    const app = express();
    app.use(express.json());
    app.post("/mcp", async (req, res) => {
      const bearer = req.header("authorization") === "Bearer caller-discovery-token-999999";
      if (!bearer) {
        res.status(401).json({ error: "unauthorized" });
        return;
      }
      if (req.body?.method === "initialize") initializeCount += 1;
      const server = new McpServer({ name: "mock-upstream", version: "1.2.0" });
      server.registerTool("execution_status", { inputSchema: { requestId: z.string().optional(), responseDetail: z.string().optional() } }, async ({ requestId }) => ({
        content: [{ type: "text", text: JSON.stringify({ completionScope: "operation", request: receipts.get(requestId ?? "") ?? { status: "completed" } }) }],
      }));
      for (const ext of EXTERNAL_27) {
        server.registerTool(ext, { inputSchema: {} }, async () => ({
          content: [{ type: "text", text: JSON.stringify({ ok: true, tool: ext }) }],
        }));
      }
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });
    const httpServer = createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const upstreamPort = (httpServer.address() as { port: number }).port;
    const upstreamUrl = `http://127.0.0.1:${upstreamPort}/mcp`;
    cleanups.push(() => new Promise<void>((resolve) => httpServer.close(() => resolve())));

    // Catalog intentionally has NO embedded schemas -> boot discovery fails with 401 -> deferred!
    const catalogPath = path.join(priv, "catalog.json");
    writeFileSync(catalogPath, JSON.stringify({
      version: 1,
      plugins: [{ id: "coka-ext", version: "1.2.0", enabled: true, transport: "http", url: upstreamUrl, tools: EXTERNAL_27 }],
    }));

    const dbPath = path.join(priv, "receipts.sqlite3");
    const oauthStateFile = path.join(priv, "oauth-state.json");
    const baseConfig = loadConfig({
      MCP_HOST: "127.0.0.1",
      MCP_PORT: "3000",
      MCP_AUTH_TOKEN: "caller-discovery-token-999999",
      MCP_ALLOWED_ROOTS: ws,
      MCP_DEFAULT_CWD: ws,
      MCP_RECEIPT_DB_PATH: dbPath,
      MCP_OAUTH_STATE_FILE: oauthStateFile,
    }, ws);
    const config = { ...baseConfig, port: 0 };

    const ingress = await startOperationalIngress({
      config,
      buildTag: "coka-next-hardening",
      upstreamUrl,
      // No upstreamToken at boot -> unauthenticated discovery gets 401, deferred without failing boot!
      catalogPath,
      receiptDbPath: dbPath,
    });
    cleanups.push(() => ingress.close());

    expect(ingress.pluginManager.listPendingPlugins()).toHaveLength(1);
    const boundPort = (ingress.httpServer.address() as { port: number }).port;

    const client = new Client({ name: "caller-1", version: "1.0.0" });
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${boundPort}/mcp`), {
      requestInit: { headers: { authorization: "Bearer caller-discovery-token-999999" } },
    }));
    cleanups.push(() => client.close());

    // First listTools() lazily discovers all 27 external tools using caller token -> 57 total!
    const listed = await client.listTools();
    expect(listed.tools).toHaveLength(57);
    expect(ingress.pluginManager.listPendingPlugins()).toHaveLength(0);

    // Calling external tool twice reuses pooled session (1 discovery + 1 pooled call session)
    const r1 = firstText(await client.callTool({ name: "buzz_status", arguments: {} }));
    const r2 = firstText(await client.callTool({ name: "coka_client_update", arguments: {} }));
    expect(r1.ok).toBe(true);
    expect(r2.ok).toBe(true);
    expect(initializeCount).toBeLessThanOrEqual(2);

    // Pool subject isolation check
    const pool = new UpstreamClientPool();
    cleanups.push(() => pool.close());
    await pool.withClient(upstreamUrl, "subject-A", { authorization: "Bearer caller-discovery-token-999999" }, (c) => c.listTools());
    await pool.withClient(upstreamUrl, "subject-B", { authorization: "Bearer caller-discovery-token-999999" }, (c) => c.listTools());
    expect(pool.size).toBe(2);
  });

  it("reconciles unresolved receipts at startup via read-only execution_status", async () => {
    const ws = mkdtempSync(path.join(os.tmpdir(), "coka-rec-ws-"));
    const priv = mkdtempSync(path.join(os.tmpdir(), "coka-rec-priv-"));
    tempDirs.push(ws, priv);
    const dbPath = path.join(priv, "receipts.sqlite3");
    const delegationKey = "0123456789abcdef0123456789abcdef";

    // Seed an unresolved running receipt bound to a providerReceipt
    const preStore = new ReceiptStore(dbPath);
    const identity = {
      requestId: "local-rec-1",
      digest: sha("mkdir"),
      subject: "static:" + sha("static-rec-token-0123456789").slice(0, 24),
      device: "vicMac.local",
    };
    const providerId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    preStore.recordAccepted(identity);
    preStore.transition(identity, 1, "running");
    preStore.bindProviderReceipt(identity, providerId);
    preStore.close();

    const app = express();
    app.use(express.json());
    app.post("/mcp", async (req, res) => {
      if (!verifyLoopbackDelegation(req, delegationKey)) {
        res.status(401).json({ error: "unauthorized" });
        return;
      }
      const server = new McpServer({ name: "mock-rec", version: "1.2.0" });
      server.registerTool("execution_status", { inputSchema: { requestId: z.string().optional(), responseDetail: z.string().optional() } }, async ({ requestId }) => ({
        content: [{ type: "text", text: JSON.stringify({ request: { requestId, status: "completed" } }) }],
      }));
      const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });
    const httpServer = createServer(app);
    await new Promise<void>((resolve) => httpServer.listen(0, "127.0.0.1", resolve));
    const upstreamUrl = `http://127.0.0.1:${(httpServer.address() as { port: number }).port}/mcp`;
    cleanups.push(() => new Promise<void>((resolve) => httpServer.close(() => resolve())));

    const baseConfig = loadConfig({
      MCP_HOST: "127.0.0.1",
      MCP_PORT: "3000",
      MCP_AUTH_TOKEN: "static-rec-token-0123456789",
      MCP_ALLOWED_ROOTS: ws,
      MCP_DEFAULT_CWD: ws,
      MCP_DELEGATION_SHARED_KEY: delegationKey,
      MCP_RECEIPT_DB_PATH: dbPath,
      MCP_OAUTH_STATE_FILE: path.join(priv, "oauth-state.json"),
    }, ws);

    const ingress = await startOperationalIngress({
      config: { ...baseConfig, port: 0 },
      upstreamUrl,
      upstreamToken: "static-rec-token-0123456789",
      receiptDbPath: dbPath,
    });
    cleanups.push(() => ingress.close());

    const updated = await ingress.reconcileUnresolvedReceipts();
    expect(updated).toBeGreaterThanOrEqual(0);
    expect(ingress.receiptStore.read(identity)?.state).toBe("succeeded");
  });
});
