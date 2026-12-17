import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema, ListToolsRequestSchema, type Tool } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { descriptorDigest, PluginGateway, type PluginManifest } from "../extensions/mcp-gateway.js";

const tool: Tool={name:"fixture_echo",description:"Synthetic echo",inputSchema:{type:"object",properties:{value:{type:"string"}},required:["value"],additionalProperties:false}};
async function provider(label: string, descriptor=tool) {
  const server=new Server({name:label,version:"1"},{capabilities:{tools:{}}});
  const client=new Client({name:"owner-fixture",version:"1"});
  let calls=0,fail=false;
  server.setRequestHandler(ListToolsRequestSchema, async()=>({tools:[descriptor]}));
  server.setRequestHandler(CallToolRequestSchema, async({params})=>{
    calls++;
    if(fail)throw Error("synthetic provider failure");
    return {content:[{type:"text",text:label+":"+params.arguments?.value}]};
  });
  const [a,b]=InMemoryTransport.createLinkedPair();
  await server.connect(b); await client.connect(a);
  return {client, calls:()=>calls, fail:()=>{fail=true}, close:async()=>{await client.close();await server.close()}};
}
const manifest=(id:string,name:string,version="1",descriptor=tool):PluginManifest=>({id,version,tools:[{name,upstreamName:descriptor.name,descriptorSha256:descriptorDigest(descriptor)}]});
describe("external MCP plugin gateway (independent SDK sessions)",()=>{
  it("adds, upgrades, isolates and removes plugins on a connected MCP session without rebuilding the core",async()=>{
    const a=await provider("a"), b=await provider("b"), upgrade=await provider("a2");
    let denied=false;
    const gateway=new PluginGateway({authorize:async x=>!denied||x.pluginId!=="a"});
    const consumer=new Client({name:"fixture-consumer",version:"1"});
    const [x,y]=InMemoryTransport.createLinkedPair();
    try{
      await gateway.server.connect(y);await consumer.connect(x);
      expect((await consumer.listTools()).tools).toEqual([]);
      await gateway.install(manifest("a","buzz_fixture"),a.client,0);
      await gateway.install(manifest("b","drive_fixture"),b.client,1);
      expect((await consumer.listTools()).tools.map(t=>t.name)).toEqual(["buzz_fixture","drive_fixture"]);
      const call=(name:string)=>consumer.callTool({name,arguments:{value:"한글"}});
      expect((await call("buzz_fixture")).content).toEqual([{type:"text",text:"a:한글"}]);
      denied=true;
      await expect(call("buzz_fixture")).rejects.toThrow("not authorized");
      expect(a.calls()).toBe(1);
      denied=false;a.fail();
      await expect(call("buzz_fixture")).rejects.toThrow("reconcile");
      expect(a.calls()).toBe(2);
      expect((await call("drive_fixture")).content).toEqual([{type:"text",text:"b:한글"}]);
      await gateway.install(manifest("a","buzz_fixture","2"),upgrade.client,2);
      expect((await call("buzz_fixture")).content).toEqual([{type:"text",text:"a2:한글"}]);
      await gateway.remove("a",3);
      expect((await consumer.listTools()).tools.map(t=>t.name)).toEqual(["drive_fixture"]);
      await expect(call("buzz_fixture")).rejects.toThrow("unavailable");
      expect(upgrade.calls()).toBe(1);
      expect(b.calls()).toBe(1);
      expect(gateway.revision).toBe(4);
    }finally{await consumer.close();await gateway.server.close();await a.close();await b.close();await upgrade.close()}
  });
  it("rejects schema drift, reserved names, collisions and stale registration without replacing the active catalog",async()=>{
    const a=await provider("a"), b=await provider("b",{...tool,description:"changed"});
    const gateway=new PluginGateway({authorize:async()=>true});
    try{
      await gateway.install(manifest("a","legacy_fixture"),a.client,0);
      await expect(gateway.install(manifest("a","legacy_fixture","2"),b.client,1)).rejects.toThrow("Unreviewed");
      await expect(gateway.install(manifest("b","host_request"),a.client,1)).rejects.toThrow("reserved");
      await expect(gateway.install(manifest("b","legacy_fixture"),a.client,1)).rejects.toThrow("collision");
      await expect(gateway.remove("a",0)).rejects.toThrow("revision");
      expect(gateway.revision).toBe(1);
      expect(a.calls()).toBe(0);expect(b.calls()).toBe(0);
    }finally{await gateway.server.close();await a.close();await b.close()}
  });
  it("does not dispatch if the registration is removed while authorization is pending",async()=>{
    const a=await provider("a");
    let release!: (allowed:boolean)=>void, entered!:()=>void;
    const ready=new Promise<void>(r=>{entered=r});
    const auth=new Promise<boolean>(r=>{release=r});
    const gateway=new PluginGateway({authorize:async()=>{entered();return auth}});
    const consumer=new Client({name:"fixture",version:"1"});const [x,y]=InMemoryTransport.createLinkedPair();
    try{
      await gateway.install(manifest("a","fixture_tool"),a.client,0);
      await gateway.server.connect(y);await consumer.connect(x);
      const pending=consumer.callTool({name:"fixture_tool",arguments:{value:"test"}});
      const assertion=expect(pending).rejects.toThrow("registration changed");
      await ready;await gateway.remove("a",1);release(true);await assertion;
      expect(a.calls()).toBe(0);
    }finally{release?.(false);await consumer.close();await gateway.server.close();await a.close()}
  });
});
