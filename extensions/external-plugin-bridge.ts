/**
 * Data-driven external MCP plugin federation on top of PluginGateway.
 * Zero core imports; hot-reloads catalog without core rebuild or restart.
 * Never copies tokens between clients or invents credentials.
 */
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

interface ActivePlugin {
  entry: PluginCatalogEntry;
  manifest: PluginManifest;
  tools: Tool[];
  stdioClient?: Client;
  stdioTransport?: StdioClientTransport;
}

export class ExternalPluginManager {
  readonly #plugins = new Map<string, ActivePlugin>();
  #revision = 0;

  constructor(
    private readonly authHeadersForCaller: CallerAuthHeaderProvider,
    private readonly defaultUpstreamHttpHeaders?: Record<string, string>,
  ) {}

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

  listAllTools(): Tool[] {
    return [...this.#plugins.values()].flatMap((p) => p.tools.map((t) => structuredClone(t)));
  }

  async loadCatalogFile(catalogPath: string): Promise<number> {
    const raw = await readFile(catalogPath, "utf8");
    const parsed = JSON.parse(raw) as PluginCatalogFile;
    if (parsed?.version !== 1 || !Array.isArray(parsed.plugins)) {
      throw new Error("Invalid plugin catalog format");
    }
    return this.applyCatalog(parsed.plugins);
  }

  async applyCatalog(entries: readonly PluginCatalogEntry[]): Promise<number> {
    const nextIds = new Set<string>();
    const prepared: ActivePlugin[] = [];

    for (const entry of entries) {
      if (entry.enabled === false) continue;
      nextIds.add(entry.id);
      const discovered = await this.#discoverPlugin(entry);
      prepared.push(discovered);
    }

    for (const [id, old] of this.#plugins) {
      if (!nextIds.has(id) && old.stdioClient) {
        await old.stdioClient.close().catch(() => {});
      }
      if (!nextIds.has(id)) {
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

    // Validate through PluginGateway's manifest & core-name collision rules.
    const probe = new PluginGateway({ authorize: async () => true });
    let rev = 0;
    for (const active of this.#plugins.values()) {
      const conn: PluginConnection = {
        listTools: async () => ({ tools: active.tools }),
        callTool: async () => ({ content: [] }),
      };
      rev = await probe.install(active.manifest, conn, rev);
    }

    this.#revision += 1;
    return this.#revision;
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
          const client = new Client({ name: `coka-next-plugin-${active.entry.id}`, version: "1.0.0" });
          const transport = new StreamableHTTPClientTransport(parsedUrl, {
            requestInit: { headers },
          });
          try {
            await client.connect(transport, { signal: options?.signal });
            return await client.callTool(params, undefined, options);
          } finally {
            await client.close().catch(() => {});
          }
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
      const client = new Client({ name: `coka-next-plugin-${active.entry.id}`, version: "1.0.0" });
      const transport = new StreamableHTTPClientTransport(parsedUrl, {
        requestInit: { headers },
      });
      try {
        await client.connect(transport);
        const res = await client.callTool({ name: binding.upstreamName, arguments: args });
        return res as { isError?: boolean; content: Array<{ type: string; text?: string }>; structuredContent?: Record<string, unknown> };
      } finally {
        await client.close().catch(() => {});
      }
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
    for (const active of this.#plugins.values()) {
      if (active.stdioClient) {
        await active.stdioClient.close().catch(() => {});
      }
    }
    this.#plugins.clear();
  }

  async #discoverPlugin(entry: PluginCatalogEntry): Promise<ActivePlugin> {
    const requested = entry.tools.map((item) =>
      typeof item === "string"
        ? { name: item, upstreamName: item }
        : { name: item.name, upstreamName: item.upstreamName ?? item.name, descriptorSha256: item.descriptorSha256 },
    );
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
      await stdioClient.connect(stdioTransport);
      const list = await stdioClient.listTools();
      for (const tool of list.tools) upstreamTools.set(tool.name, tool);
    } else {
      if (!entry.url) throw new Error(`HTTP plugin ${entry.id} missing url`);
      const parsedUrl = new URL(entry.url);
      const headers = this.defaultUpstreamHttpHeaders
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
        await client.connect(transport);
        const list = await client.listTools();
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
