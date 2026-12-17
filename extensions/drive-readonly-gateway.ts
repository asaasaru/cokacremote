/**
 * Independent read-only Drive Transfer extension for an operator-owned stdio client.
 * No remote listener, no production token handling, no Drive uploads.
 * The launcher owner selects the already-reviewed existing connector checkout.
 * This is not the remote Coka OAuth/authorization boundary.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { realpath, stat } from "node:fs/promises";
import path from "node:path";
import { PluginGateway, type PluginManifest } from "./mcp-gateway.js";

const manifest: PluginManifest = {
  id: "drive-transfer", version: "1.1.0",
  tools: [{name:"drive_namespaces",upstreamName:"drive_namespaces",
    descriptorSha256:"cda34cab95c66718e4cead0bbe51cf7f25be6fbdcdf863c36cdaeea9101070cc"},
    {name:"drive_health",upstreamName:"drive_health",descriptorSha256:"3f7246a77cb21f967300c623e3e330de3f8c8a767ceab88301400d43c002d66e"}],
};

async function main() {
  const args = process.argv.slice(2);
  if (args.length !== 2 || args[0] !== "--connector-root" || !path.isAbsolute(args[1]!))
    throw Error("Usage: drive-readonly-gateway --connector-root ABSOLUTE_REVIEWED_CHECKOUT");
  const root = await realpath(args[1]!);
  if (!(await stat(path.join(root,"drive_transfer","mcp_server.py"))).isFile())
    throw Error("Existing Drive Transfer provider not found");
  const provider = new Client({name:"coka-drive-extension",version:"1.0.0"});
  const env:Record<string,string> = {PATH:process.env.PATH??"",PYTHONDONTWRITEBYTECODE:"1",DRIVE_TRANSFER_MCP_ALLOW_UPLOAD:"0"};
  if(process.platform==="win32"&&process.env.SystemRoot)env.SystemRoot=process.env.SystemRoot;
  const transport = new StdioClientTransport({
    command:process.platform==="win32"?"python.exe":"python3",
    args:["-B","-m","drive_transfer.mcp_server"], cwd:root,env,stderr:"pipe",
  });
  const gateway = new PluginGateway({authorize:async x=>x.pluginId===manifest.id&&x.version===manifest.version&&
    x.name===x.upstreamName&&(
      (x.name==="drive_namespaces"&&Object.keys(x.arguments).length===0)||
      (x.name==="drive_health"&&Object.keys(x.arguments).length===1&&
        typeof x.arguments.namespace==="string"&&x.arguments.namespace.length>0))});
  let closing:Promise<void>|undefined;
  const close=()=>closing??=Promise.resolve().then(async()=>{try{await gateway.server.close()}finally{await provider.close()}});
  try {
    await provider.connect(transport);
    const version=provider.getServerVersion();
    if(version?.name!=="policy-drive-transfer"||version.version!==manifest.version)throw Error("Unreviewed Drive provider version");
    const catalog=await provider.listTools();
    if(catalog.nextCursor||catalog.tools.map(t=>t.name).sort().join(",")!=="drive_health,drive_namespaces")
      throw Error("Unreviewed or write-enabled Drive provider catalog");
    await gateway.install(manifest,provider,0);
    gateway.server.onclose=()=>{void close().catch(()=>{process.exitCode=1})};
    process.once("SIGINT",()=>{void close()});
    process.once("SIGTERM",()=>{void close()});
    await gateway.server.connect(new StdioServerTransport());
  } catch(error) {
    await close();
    throw error;
  }
}
main().catch(error=>{console.error("Drive read-only extension:",error instanceof Error?error.message:"startup failed");process.exitCode=1});
