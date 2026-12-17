/** Optional MCP gateway, outside the Native core. Owner-provisioned sessions only. */
import { createHash } from "node:crypto";
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema, McpError, ErrorCode, type Tool } from "@modelcontextprotocol/sdk/types.js";

export type PluginConnection = Pick<Client, "listTools" | "callTool">;
export interface PluginBinding { readonly name: string; readonly upstreamName: string; readonly descriptorSha256: string }
export interface PluginManifest { readonly id: string; readonly version: string; readonly tools: readonly PluginBinding[] }
export interface PluginPolicy {
  /** Session identity and live policy are supplied by the authenticated connection owner, never by tool arguments. */
  authorize(input: { pluginId: string; version: string; name: string; upstreamName: string; arguments: Record<string, unknown> }): Promise<boolean>;
}
type Entry = { manifest: PluginManifest; client: PluginConnection; tools: ReadonlyMap<string, { descriptor: Tool; upstreamName: string }> };
const CORE_NAMES = new Set([
  "exec_command","run_script","write_stdin","read_process","terminate_process","list_processes",
  "list_directory","stat_path","read_file","write_file","replace_in_file","apply_patch","upload_file",
  "download_file","make_directory","copy_path","move_path","remove_path","chmod_path","hash_file",
  "execution_preflight","host_request","host_file_read","host_file_write_cas","host_file_patch_cas",
  "host_cancel","execution_wait","execution_status","execution_result","execution_verify",
]);
const validName = (s: string) => typeof s === "string" && /^[A-Za-z0-9_.-]{1,128}$/.test(s);
function canonical(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object")
    return Object.fromEntries(Object.entries(value).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0).map(([k,v])=>[k,canonical(v)]));
  return value;
}
export function descriptorDigest(tool: Tool): string {
  return createHash("sha256").update(JSON.stringify(canonical(tool))).digest("hex");
}

/**
 * Per-authenticated-session gateway. Registration is an owner-only API, not an MCP tool.
 * It does not create upstream connections, credentials, subprocesses or approval grants.
 * Connection lifecycle and independently authenticated upstream authorization remain with the owner.
 */
export class PluginGateway {
  readonly server = new Server({ name: "coka-extension-gateway", version: "0.1.0" },
    { capabilities: { tools: { listChanged: true } } });
  #revision = 0;
  #plugins = new Map<string, Entry>();
  constructor(private readonly policy: PluginPolicy) {
    this.server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [...this.#plugins.values()].flatMap(p => [...p.tools.values()].map(t => structuredClone(t.descriptor))),
    }));
    this.server.setRequestHandler(CallToolRequestSchema, async ({ params }, extra) => {
      const entry = [...this.#plugins.values()].find(p => p.tools.has(params.name));
      const binding = entry?.tools.get(params.name);
      if (!entry || !binding) throw new McpError(ErrorCode.InvalidParams, "Plugin tool unavailable");
      const args = structuredClone(params.arguments ?? {});
      let allowed = false;
      try {
        allowed = await this.policy.authorize({pluginId:entry.manifest.id,version:entry.manifest.version,
          name:params.name,upstreamName:binding.upstreamName,arguments:structuredClone(args)});
      } catch { /* authorization unavailable: no dispatch */ }
      if (!allowed || extra.signal.aborted || this.#plugins.get(entry.manifest.id) !== entry)
        throw new McpError(ErrorCode.InvalidRequest, "Plugin call not authorized or registration changed");
      // Do not retry, route elsewhere, or turn unknown execution into a success receipt.
      try { return await entry.client.callTool({name:binding.upstreamName,arguments:args}, undefined, {signal:extra.signal}); }
      catch { throw new McpError(ErrorCode.InternalError, "Plugin response unavailable; reconcile the original request before retry"); }
    });
  }
  get revision(): number { return this.#revision; }
  async install(manifestInput: PluginManifest, client: PluginConnection, expectedRevision: number): Promise<number> {
    this.#checkRevision(expectedRevision);
    const manifest = structuredClone(manifestInput);
    if (!validName(manifest.id) || !validName(manifest.version) || !Array.isArray(manifest.tools) || !manifest.tools.length)
      throw Error("Invalid plugin manifest");
    const names = new Set<string>();
    for (const t of manifest.tools) {
      if (!validName(t.name) || !validName(t.upstreamName) || !/^[a-f0-9]{64}$/.test(t.descriptorSha256)
          || CORE_NAMES.has(t.name) || names.has(t.name)) throw Error("Invalid or reserved plugin tool");
      names.add(t.name);
    }
    const catalog = new Map<string, Tool>(), cursors = new Set<string>();
    let cursor: string | undefined;
    do {
      const page = await client.listTools(cursor ? {cursor} : {});
      for (const tool of page.tools) {
        if (catalog.has(tool.name)) throw Error("Duplicate upstream tool");
        catalog.set(tool.name, tool);
      }
      cursor = page.nextCursor;
      if (cursor && (cursors.has(cursor) || cursors.size >= 128)) throw Error("Invalid upstream pagination");
      if (cursor) cursors.add(cursor);
    } while(cursor);
    const tools = new Map<string, {descriptor: Tool; upstreamName: string}>();
    for (const binding of manifest.tools) {
      const tool = catalog.get(binding.upstreamName);
      if (!tool || descriptorDigest(tool) !== binding.descriptorSha256)
        throw Error("Unreviewed upstream descriptor");
      tools.set(binding.name,{descriptor:{...structuredClone(tool),name:binding.name},upstreamName:binding.upstreamName});
    }
    this.#checkRevision(expectedRevision);
    for (const [id,existing] of this.#plugins) {
      if (id === manifest.id) continue;
      for (const name of tools.keys()) if (existing.tools.has(name)) throw Error("Plugin name collision");
    }
    this.#plugins.set(manifest.id,{manifest,client,tools});
    return this.#changed();
  }
  async remove(id: string, expectedRevision: number): Promise<number> {
    this.#checkRevision(expectedRevision);
    if (!this.#plugins.delete(id)) throw Error("Unknown plugin");
    return this.#changed();
  }
  #checkRevision(expected: number) {
    if (expected !== this.#revision) throw Error("Plugin catalog revision conflict");
  }
  async #changed(): Promise<number> {
    const revision = ++this.#revision;
    // A lost notification is not a failed registration; tools/list is authoritative.
    if (this.server.transport) await this.server.sendToolListChanged().catch(()=>{});
    return revision;
  }
}
