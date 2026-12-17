/**
 * Data-driven external MCP plugin federation on top of PluginGateway.
 * Zero core imports; hot-reloads catalog without core rebuild or restart.
 * Never copies tokens between clients or invents credentials.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import type { Tool } from "@modelcontextprotocol/sdk/types.js";
import { PluginGateway, descriptorDigest, type PluginBinding, type PluginConnection, type PluginManifest } from "./mcp-gateway.js";

export interface PluginCatalogToolEntry {
  name: string;
  upstreamName?: string;
  descriptorSha256?: string;
  title?: string;
  description?: string;
  inputSchema?: Tool["inputSchema"];
  annotations?: Tool["annotations"];
  execution?: Tool["execution"];
}

export interface PluginCatalogEntry {
  id: string;
  version: string;
  enabled?: boolean;
  transport: "http" | "stdio";
  url?: string;
  command?: string;
  args?: string[];
  cwd?: string;
  env?: Record<string, string>;
  tools: Array<string | PluginCatalogToolEntry>;
}

export interface PluginCatalogFile {
  version: 1;
  plugins: PluginCatalogEntry[];
}

export interface CallerAuthHeaderProvider {
  (input: { pluginId: string; url: string; method: string; path: string }): Record<string, string> | Promise<Record<string, string>>;
}

export interface CatalogApplyOptions {
  allowDeferredHttp?: boolean;
}

interface ActivePlugin {
  entry: PluginCatalogEntry;
  manifest: PluginManifest;
  tools: Tool[];
  stdioClient?: Client;
  stdioTransport?: StdioClientTransport;
}

interface PooledClientEntry {
  key: string;
  clientPromise: Promise<Client>;
  lastUsedAt: number;
}

function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      timer.unref?.();
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

function poolKeyFor(targetUrl: string, subjectId: string, headers: Record<string, string>): string {
  const normalizedHeaders = Object.entries(headers)
    .map(([k, v]) => [k.toLowerCase(), v] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return createHash("sha256")
    .update(JSON.stringify([targetUrl, subjectId, normalizedHeaders]))
    .digest("hex");
}

/**
 * Per-subject, per-credential short-lived MCP HTTP client pool.
 * Eliminates repeated initialize handshakes without sharing tokens across subjects.
 */
export class UpstreamClientPool {
  readonly #entries = new Map<string, PooledClientEntry>();
  readonly #maxEntries: number;
  readonly #idleTtlMs: number;
  readonly #connectTimeoutMs: number;
  readonly #sweepTimer: ReturnType<typeof setInterval>;

  constructor(options?: { maxEntries?: number; idleTtlMs?: number; connectTimeoutMs?: number }) {
    this.#maxEntries = options?.maxEntries ?? 32;
    this.#idleTtlMs = options?.idleTtlMs ?? 45_000;
    this.#connectTimeoutMs = options?.connectTimeoutMs ?? 8_000;
    this.#sweepTimer = setInterval(() => {
      void this.#evictIdle();
    }, 15_000);
    this.#sweepTimer.unref?.();
  }

  get size(): number {
    return this.#entries.size;
  }

  async withClient<T>(
    targetUrl: string,
    subjectId: string,
    headers: Record<string, string>,
    fn: (client: Client) => Promise<T>,
  ): Promise<T> {
    const key = poolKeyFor(targetUrl, subjectId, headers);
    let entry = this.#entries.get(key);
    if (entry && Date.now() - entry.lastUsedAt > this.#idleTtlMs) {
      this.#entries.delete(key);
      void entry.clientPromise.then((c) => c.close()).catch(() => {});
      entry = undefined;
    }
    if (!entry) {
      if (this.#entries.size >= this.#maxEntries) {
        let oldestKey: string | undefined;
        let oldestTime = Infinity;
        for (const [k, v] of this.#entries) {
          if (v.lastUsedAt < oldestTime) {
            oldestTime = v.lastUsedAt;
            oldestKey = k;
          }
        }
        if (oldestKey) {
          const evicted = this.#entries.get(oldestKey);
          this.#entries.delete(oldestKey);
          if (evicted) void evicted.clientPromise.then((c) => c.close()).catch(() => {});
        }
      }
      const parsedUrl = new URL(targetUrl);
      const clientPromise = (async () => {
        const client = new Client({ name: "coka-next-pooled-client", version: "1.0.0" });
        const transport = new StreamableHTTPClientTransport(parsedUrl, {
          requestInit: { headers },
        });
        try {
          await withTimeout(client.connect(transport), this.#connectTimeoutMs, `connect ${parsedUrl.origin}`);
          return client;
        } catch (err) {
          await client.close().catch(() => {});
          throw err;
        }
      })();
      entry = { key, clientPromise, lastUsedAt: Date.now() };
      this.#entries.set(key, entry);
    }

    let client: Client;
    try {
      client = await entry.clientPromise;
    } catch (err) {
      if (this.#entries.get(key) === entry) this.#entries.delete(key);
      throw err;
    }

    entry.lastUsedAt = Date.now();
    try {
      const result = await fn(client);
      entry.lastUsedAt = Date.now();
      return result;
    } catch (err) {
      // Evict broken client immediately; never replay mutations.
      if (this.#entries.get(key) === entry) this.#entries.delete(key);
      void client.close().catch(() => {});
      throw err;
    }
  }

  async #evictIdle(): Promise<void> {
    const cutoff = Date.now() - this.#idleTtlMs;
    for (const [key, entry] of this.#entries) {
      if (entry.lastUsedAt < cutoff) {
        this.#entries.delete(key);
        await entry.clientPromise.then((c) => c.close()).catch(() => {});
      }
    }
  }

  async close(): Promise<void> {
    clearInterval(this.#sweepTimer);
    const all = [...this.#entries.values()];
    this.#entries.clear();
    await Promise.all(all.map((entry) => entry.clientPromise.then((c) => c.close()).catch(() => {})));
  }
}

export class ExternalPluginManager {
  readonly #plugins = new Map<string, ActivePlugin>();
  readonly #pendingEntries = new Map<string, { entry: PluginCatalogEntry; lastAttemptAt: number; triedWithCallerToken: boolean }>();
  readonly #pool: UpstreamClientPool;
  #revision = 0;

  constructor(
    private readonly authHeadersForCaller: CallerAuthHeaderProvider,
    private readonly defaultUpstreamHttpHeaders?: Record<string, string>,
    pool?: UpstreamClientPool,
  ) {
    this.#pool = pool ?? new UpstreamClientPool();
  }

  get revision(): number {
    return this.#revision;
  }

  listPlugins(): Array<{ id: string; version: string; transport: string; toolCount: number }> {
    return [...this.#plugins.values()].map((p) => ({
      id: p.entry.id,
      version: p.entry.version,
      transport: p.entry.transport,
      toolCount: p.tools.length,
    }));
  }

  listPendingPlugins(): Array<{ id: string; version: string; transport: string }> {
    return [...this.#pendingEntries.values()].map((p) => ({
      id: p.entry.id,
      version: p.entry.version,
      transport: p.entry.transport,
    }));
  }

  listAllTools(): Tool[] {
    return [...this.#plugins.values()].flatMap((p) => p.tools.map((t) => structuredClone(t)));
  }

  async loadCatalogFile(catalogPath: string, options?: CatalogApplyOptions): Promise<number> {
    const raw = await readFile(catalogPath, "utf8");
    const parsed = JSON.parse(raw) as PluginCatalogFile;
    if (parsed?.version !== 1 || !Array.isArray(parsed.plugins)) {
      throw new Error("Invalid plugin catalog format");
    }
    return this.applyCatalog(parsed.plugins, options);
  }

  async applyCatalog(entries: readonly PluginCatalogEntry[], options?: CatalogApplyOptions): Promise<number> {
    const nextIds = new Set<string>();
    const prepared: ActivePlugin[] = [];
    const nextPending = new Map<string, { entry: PluginCatalogEntry; lastAttemptAt: number; triedWithCallerToken: boolean }>();

    for (const entry of entries) {
      if (entry.enabled === false) continue;
      nextIds.add(entry.id);
      try {
        const discovered = await this.#discoverPlugin(entry);
        prepared.push(discovered);
      } catch (error) {
        if (options?.allowDeferredHttp && entry.transport === "http") {
          nextPending.set(entry.id, { entry, lastAttemptAt: Date.now(), triedWithCallerToken: false });
        } else {
          for (const p of prepared) {
            if (p.stdioClient) await p.stdioClient.close().catch(() => {});
          }
          throw error;
        }
      }
    }

    for (const [id, old] of this.#plugins) {
      if (!nextIds.has(id) || nextPending.has(id)) {
        if (old.stdioClient) await old.stdioClient.close().catch(() => {});
        this.#plugins.delete(id);
      }
    }

    for (const item of prepared) {
      const prev = this.#plugins.get(item.entry.id);
      if (prev?.stdioClient && prev.stdioClient !== item.stdioClient) {
        await prev.stdioClient.close().catch(() => {});
      }
      this.#plugins.set(item.entry.id, item);
    }

    this.#pendingEntries.clear();
    for (const [id, pending] of nextPending) {
      this.#pendingEntries.set(id, pending);
    }

    await this.#validateActivePlugins();
    if (prepared.length > 0 || nextIds.size === 0 || this.#revision === 0) {
      this.#revision += 1;
    }
    return this.#revision;
  }

  async ensurePendingDiscovered(callerContext?: { subjectId: string; bearerToken?: string }): Promise<boolean> {
    if (this.#pendingEntries.size === 0) return false;
    const now = Date.now();
    let promoted = false;

    for (const [id, pending] of [...this.#pendingEntries.entries()]) {
      const hasCallerToken = Boolean(callerContext?.bearerToken);
      const allowImmediateWithNewToken = hasCallerToken && !pending.triedWithCallerToken;
      if (!allowImmediateWithNewToken && now - pending.lastAttemptAt < 3_000) continue;
      pending.lastAttemptAt = now;
      if (hasCallerToken) pending.triedWithCallerToken = true;
      try {
        const targetUrl = pending.entry.url;
        let headers: Record<string, string> | undefined;
        if (targetUrl) {
          const parsedUrl = new URL(targetUrl);
          headers = await this.authHeadersForCaller({
            pluginId: id,
            url: targetUrl,
            method: "POST",
            path: parsedUrl.pathname,
          });
          if (callerContext?.bearerToken && !headers.authorization && !headers.Authorization) {
            headers.authorization = `Bearer ${callerContext.bearerToken}`;
          }
        }
        const discovered = await this.#discoverPlugin(pending.entry, headers);
        this.#plugins.set(id, discovered);
        this.#pendingEntries.delete(id);
        promoted = true;
      } catch {
        // Keep deferred without stalling caller requests.
      }
    }

    if (promoted) {
      await this.#validateActivePlugins();
      this.#revision += 1;
    }
    return promoted;
  }

  async #validateActivePlugins(): Promise<void> {
    const probe = new PluginGateway({ authorize: async () => true });
    let rev = 0;
    for (const active of this.#plugins.values()) {
      const conn: PluginConnection = {
        listTools: async () => ({ tools: active.tools }),
        callTool: async () => ({ content: [] }),
      };
      rev = await probe.install(active.manifest, conn, rev);
    }
  }

  /**
   * Build a per-authenticated-session PluginGateway bound to THIS caller's credentials only.
   * Never copies tokens between clients; isolates upstream failures cleanly.
   */
  async createSessionGateway(callerContext: {
    subjectId: string;
    bearerToken?: string;
    authorize?: (input: { pluginId: string; version: string; name: string; upstreamName: string; arguments: Record<string, unknown> }) => Promise<boolean>;
  }): Promise<PluginGateway> {
    const gateway = new PluginGateway({
      authorize: async (input) => {
        if (!callerContext.subjectId) return false;
        return callerContext.authorize ? callerContext.authorize(input) : true;
      },
    });
    let rev = 0;
    for (const active of this.#plugins.values()) {
      const conn: PluginConnection = {
        listTools: async () => ({ tools: active.tools }),
        callTool: async (params, _schema, options) => {
          if (active.entry.transport === "stdio") {
            if (!active.stdioClient) {
              throw new Error(`Plugin ${active.entry.id} is disconnected`);
            }
            return active.stdioClient.callTool(params, undefined, options);
          }
          const targetUrl = active.entry.url!;
          const parsedUrl = new URL(targetUrl);
          const headers = await this.authHeadersForCaller({
            pluginId: active.entry.id,
            url: targetUrl,
            method: "POST",
            path: parsedUrl.pathname,
          });
          if (callerContext.bearerToken && !headers.authorization && !headers.Authorization) {
            headers.authorization = `Bearer ${callerContext.bearerToken}`;
          }
          return this.#pool.withClient(targetUrl, callerContext.subjectId, headers, (client) =>
            client.callTool(params, undefined, options),
          );
        },
      };
      rev = await gateway.install(active.manifest, conn, rev);
    }
    return gateway;
  }

  async callPluginTool(
    toolName: string,
    args: Record<string, unknown>,
    callerContext: { subjectId: string; bearerToken?: string },
  ): Promise<{ isError?: boolean; content: Array<{ type: string; text?: string }>; structuredContent?: Record<string, unknown> }> {
    const active = [...this.#plugins.values()].find((p) => p.manifest.tools.some((t) => t.name === toolName));
    if (!active) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify({ error: "plugin_tool_unavailable", tool: toolName, automaticReplay: false }) }],
      };
    }
    const binding = active.manifest.tools.find((t) => t.name === toolName)!;
    try {
      if (active.entry.transport === "stdio") {
        if (!active.stdioClient) throw new Error("STDIO plugin unavailable");
        const res = await active.stdioClient.callTool({ name: binding.upstreamName, arguments: args });
        return res as { isError?: boolean; content: Array<{ type: string; text?: string }>; structuredContent?: Record<string, unknown> };
      }
      const targetUrl = active.entry.url!;
      const parsedUrl = new URL(targetUrl);
      const headers = await this.authHeadersForCaller({
        pluginId: active.entry.id,
        url: targetUrl,
        method: "POST",
        path: parsedUrl.pathname,
      });
      if (callerContext.bearerToken && !headers.authorization && !headers.Authorization) {
        headers.authorization = `Bearer ${callerContext.bearerToken}`;
      }
      const res = await this.#pool.withClient(targetUrl, callerContext.subjectId, headers, (client) =>
        client.callTool({ name: binding.upstreamName, arguments: args }),
      );
      return res as { isError?: boolean; content: Array<{ type: string; text?: string }>; structuredContent?: Record<string, unknown> };
    } catch {
      return {
        isError: true,
        content: [{
          type: "text",
          text: JSON.stringify({
            error: "plugin_unavailable",
            pluginId: active.entry.id,
            tool: toolName,
            automaticReplay: false,
            message: "Plugin response unavailable; reconcile original request before retry",
          }),
        }],
      };
    }
  }

  async close(): Promise<void> {
    this.#pendingEntries.clear();
    await this.#pool.close();
    for (const active of this.#plugins.values()) {
      if (active.stdioClient) {
        await active.stdioClient.close().catch(() => {});
      }
    }
    this.#plugins.clear();
  }

  async #discoverPlugin(entry: PluginCatalogEntry, overrideHttpHeaders?: Record<string, string>): Promise<ActivePlugin> {
    const requested = entry.tools.map((item) =>
      typeof item === "string"
        ? { name: item, upstreamName: item }
        : {
            name: item.name,
            upstreamName: item.upstreamName ?? item.name,
            descriptorSha256: item.descriptorSha256,
            title: item.title,
            description: item.description,
            inputSchema: item.inputSchema,
            annotations: item.annotations,
            execution: item.execution,
          },
    );

    if (
      entry.transport === "http" &&
      entry.url &&
      requested.length > 0 &&
      requested.every((r) => r.inputSchema !== undefined)
    ) {
      const bindings: PluginBinding[] = [];
      const selectedTools: Tool[] = [];
      for (const req of requested) {
        const tool: Tool = {
          name: req.upstreamName,
          ...(req.title ? { title: req.title } : {}),
          description: req.description ?? "",
          inputSchema: req.inputSchema!,
          ...(req.annotations ? { annotations: req.annotations } : {}),
          ...(req.execution ? { execution: req.execution } : {}),
        };
        const actualSha = descriptorDigest(tool);
        if (req.descriptorSha256 && req.descriptorSha256 !== actualSha) {
          throw new Error(`Plugin ${entry.id} descriptor SHA mismatch for ${req.name}`);
        }
        bindings.push({ name: req.name, upstreamName: req.upstreamName, descriptorSha256: actualSha });
        selectedTools.push({ ...structuredClone(tool), name: req.name });
      }
      return {
        entry,
        manifest: { id: entry.id, version: entry.version, tools: bindings },
        tools: selectedTools,
      };
    }

    const upstreamTools = new Map<string, Tool>();
    let stdioClient: Client | undefined;
    let stdioTransport: StdioClientTransport | undefined;

    if (entry.transport === "stdio") {
      if (!entry.command) throw new Error(`STDIO plugin ${entry.id} missing command`);
      stdioClient = new Client({ name: `coka-next-stdio-${entry.id}`, version: "1.0.0" });
      stdioTransport = new StdioClientTransport({
        command: entry.command,
        args: entry.args ?? [],
        ...(entry.cwd ? { cwd: entry.cwd } : {}),
        env: { PATH: process.env.PATH ?? "", ...(entry.env ?? {}) },
        stderr: "pipe",
      });
      await withTimeout(stdioClient.connect(stdioTransport), 6_000, `STDIO connect ${entry.id}`);
      const list = await withTimeout(stdioClient.listTools(), 6_000, `STDIO listTools ${entry.id}`);
      for (const tool of list.tools) upstreamTools.set(tool.name, tool);
    } else {
      if (!entry.url) throw new Error(`HTTP plugin ${entry.id} missing url`);
      const parsedUrl = new URL(entry.url);
      const headers = overrideHttpHeaders
        ? { ...overrideHttpHeaders }
        : this.defaultUpstreamHttpHeaders
          ? { ...this.defaultUpstreamHttpHeaders }
          : await this.authHeadersForCaller({
              pluginId: entry.id,
              url: entry.url,
              method: "POST",
              path: parsedUrl.pathname,
            });
      const client = new Client({ name: `coka-next-discover-${entry.id}`, version: "1.0.0" });
      const transport = new StreamableHTTPClientTransport(parsedUrl, {
        requestInit: { headers },
      });
      try {
        await withTimeout(client.connect(transport), 6_000, `HTTP connect ${entry.id}`);
        const list = await withTimeout(client.listTools(), 6_000, `HTTP listTools ${entry.id}`);
        for (const tool of list.tools) upstreamTools.set(tool.name, tool);
      } finally {
        await client.close().catch(() => {});
      }
    }

    const bindings: PluginBinding[] = [];
    const selectedTools: Tool[] = [];
    for (const req of requested) {
      const tool = upstreamTools.get(req.upstreamName);
      if (!tool) {
        if (stdioClient) await stdioClient.close().catch(() => {});
        throw new Error(`Plugin ${entry.id} missing upstream tool ${req.upstreamName}`);
      }
      const actualSha = descriptorDigest(tool);
      if (req.descriptorSha256 && req.descriptorSha256 !== actualSha) {
        if (stdioClient) await stdioClient.close().catch(() => {});
        throw new Error(`Plugin ${entry.id} descriptor SHA mismatch for ${req.name}`);
      }
      bindings.push({ name: req.name, upstreamName: req.upstreamName, descriptorSha256: actualSha });
      selectedTools.push({ ...structuredClone(tool), name: req.name });
    }

    return {
      entry,
      manifest: { id: entry.id, version: entry.version, tools: bindings },
      tools: selectedTools,
      ...(stdioClient ? { stdioClient } : {}),
      ...(stdioTransport ? { stdioTransport } : {}),
    };
  }
}
