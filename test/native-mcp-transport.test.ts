import { createHash, randomUUID } from "node:crypto";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { describe, expect, it } from "vitest";
import { bindNativeMcpTransport } from "../src/native-mcp-transport.js";
import { NativeCasClient, type CasWrite } from "../src/native-cas-client.js";

const sha = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");

describe("Native compatibility through the MCP SDK", () => {
  it("connects a real SDK client to a fixed disposable fixture and verifies CAS once", async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), "coka-sdk-cas-"));
    const target = path.join(root, "marker.txt");
    const ctx = {subjectId:"fixture-user", deviceId:"fixture-device", projectId:"fixture-project"};
    const input: CasWrite = {op:"write",path:target,content:"SDK fixture 한글\n",expectedSha256:"absent"};
    const server = new Server({name:"native-fixture",version:"1"}, {capabilities:{tools:{}}});
    const client = new Client({name:"candidate-test",version:"1"});
    const jobs = new Map<string,Record<string,unknown>>();
    let writes = 0;
    const reply = (data:Record<string,unknown>) => ({content:[{type:"text" as const,text:JSON.stringify(data)}],structuredContent:data});
    server.setRequestHandler(CallToolRequestSchema, async ({params}) => {
      const args = params.arguments ?? {};
      if (params.name === "execution_status") {
        const job = jobs.get(String(args.requestId));
        if (!job) throw Error("Unknown fixture receipt");
        return reply({completionScope:"operation",request:job});
      }
      const r = args.request as Record<string,unknown> | undefined;
      // Fixed fixture only: no external path, credential, command, or project.
      if (args.projectId !== ctx.projectId || !r || r.path !== target ||
          !(r.op === "stat" || (r.op === "write" && r.content === input.content && r.expectedSha256 === "absent"))) {
        return reply({decision:"DENY"});
      }
      if (params.name === "execution_preflight") return reply({decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId});
      if (params.name !== "host_request") throw Error("Unexpected fixture call");
      if (r.op === "write") {
        await writeFile(target,input.content,{flag:"wx"});
        writes++;
      }
      const data = await readFile(target);
      const output = {path:target,sha256:sha(data),...(r.op==="write"?{changed:true}:{size:data.length})};
      const requestId = randomUUID();
      jobs.set(requestId,{...ctx,requestId,backend:"agentcore.native",capability:r.op==="write"?"host.write":"host.read",status:"completed",nativeRequest:r,actionDigest:sha(JSON.stringify(r)),result:{testsPassed:true,output:JSON.stringify(output)}});
      return reply({transportRequestId:requestId});
    });
    const [a,b] = InMemoryTransport.createLinkedPair();
    try {
      await server.connect(b);
      await client.connect(a);
      const call = bindNativeMcpTransport(client);
      const adapter = new NativeCasClient(call,ctx);
      const outcome = await adapter.submit(input);
      expect(outcome.kind).toBe("verified-write");
      if (outcome.kind !== "verified-write") throw Error("Fixture receipt not verified");
      expect((await adapter.observe(outcome.requestId,input)).kind).toBe("verified-write");
      expect(writes).toBe(1);
      expect(await readFile(target,"utf8")).toBe(input.content);
      expect(await adapter.submit({...input,path:path.join(root,"unapproved")})).toMatchObject({kind:"not-admitted"});
      await expect(call({name:"unknown-tool",arguments:{}})).rejects.toThrow("Unsupported");
    } finally {
      await client.close();
      await server.close();
      await rm(root,{recursive:true,force:true});
    }
  });
});
