import {mkdtemp,rm} from "node:fs/promises";
import {createHash} from "node:crypto";
import os from "node:os";
import path from "node:path";
import {describe,it,expect,vi,beforeEach,afterEach} from "vitest";
import {ReceiptStore} from "../src/receipt-store.js";
import {NativeExecClient,type NativeExecRequest} from "../src/native-exec-client.js";
import {NativeCasClient,type CasWrite} from "../src/native-cas-client.js";
import type {AuthenticatedCall} from "../src/native-read-client.js";
const ctx={subjectId:"fixture-user",deviceId:"fixture-device",projectId:"fixture"};
const command:NativeExecRequest={op:"exec",executable:"git",args:["--version"]};
const write:CasWrite={op:"write",path:"marker.txt",content:"synthetic\n",expectedSha256:"absent"};
const id="12345678-1234-4234-8234-123456789012",readId="12345678-1234-4234-8234-123456789013";
const hash=(s:string)=>createHash("sha256").update(s).digest("hex");
const allowed={decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId};
function status(request:object,requestId:string,capability:string,output:object){
 return {completionScope:"operation",request:{...ctx,requestId,backend:"agentcore.native",capability,
 nativeRequest:request,actionDigest:hash(JSON.stringify(request)),status:"completed",result:{testsPassed:true,output:JSON.stringify(output)}}};
}
function fixture(){
 const call=vi.fn<AuthenticatedCall>(async t=>{
   if(t.name==="execution_preflight")return allowed;
   if(t.name==="host_request")return {transportRequestId:id};
   if(t.name==="execution_status")return status(command,id,"host.exec",{returncode:0,timedOut:false,cancelled:false});
   throw Error("Unexpected call");
 });
 return call;
}
let root:string,db:string,store:ReceiptStore;
beforeEach(async()=>{root=await mkdtemp(path.join(os.tmpdir(),"coka-submission-"));db=path.join(root,"receipt.sqlite");store=new ReceiptStore(db)});
afterEach(async()=>{store.close();await rm(root,{recursive:true,force:true})});
describe("durable reservation in actual Native command/CAS adapters",()=>{
 it("reopens the original provider receipt without a second execution",async()=>{
   const call=fixture();
   expect(await new NativeExecClient(call,ctx).submit(command,{store,requestId:"operation-1"})).toMatchObject({kind:"verified-exec",requestId:id});
   store.close();store=new ReceiptStore(db);
   expect(await new NativeExecClient(call,ctx).submit(command,{store,requestId:"operation-1"})).toMatchObject({kind:"verified-exec",requestId:id});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
 });
 it("does not replay an unresolved submission after restart",async()=>{
   const call=fixture();
   call.mockResolvedValueOnce(allowed).mockRejectedValueOnce(Error("lost provider response"));
   expect(await new NativeExecClient(call,ctx).submit(command,{store,requestId:"operation-2"})).toMatchObject({kind:"submission-unknown"});
   store.close();store=new ReceiptStore(db);
   expect(await new NativeExecClient(call,ctx).submit(command,{store,requestId:"operation-2"})).toMatchObject({kind:"submission-unknown"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
 });
 it("does not reuse an operation ID for different arguments or project",async()=>{
   const call=fixture(),client=new NativeExecClient(call,ctx),reservation={store,requestId:"operation-3"};
   await client.submit(command,reservation);
   expect(await client.submit({...command,args:["--help"]},reservation)).toMatchObject({kind:"submission-unknown"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
   const other={...ctx,projectId:"different"};
   call.mockResolvedValueOnce({...allowed,projectId:other.projectId});
   expect(await new NativeExecClient(call,other).submit(command,reservation)).toMatchObject({kind:"submission-unknown"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
 });
 it("reserves only once across concurrent connections to the same DB",async()=>{
   const call=fixture(),other=new ReceiptStore(db);
   try{
     const results=await Promise.all([new NativeExecClient(call,ctx).submit(command,{store,requestId:"operation-4"}),new NativeExecClient(call,ctx).submit(command,{store:other,requestId:"operation-4"})]);
     expect(results.some(r=>r.kind==="verified-exec")).toBe(true);
     expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
   }finally{other.close()}
 });
 it("checks existing provider permission before reusing a receipt",async()=>{
   const call=fixture(),client=new NativeExecClient(call,ctx),reservation={store,requestId:"operation-5"};
   await client.submit(command,reservation);
   call.mockResolvedValueOnce({...allowed,decision:"DENY"});
   expect(await client.submit(command,reservation)).toMatchObject({kind:"not-admitted",reason:"DENY"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
 });
 it("reconciles a reserved CAS write using fresh stat only; never writes again",async()=>{
   const call=vi.fn<AuthenticatedCall>(async t=>{
     if(t.name==="execution_preflight")return allowed;
     if(t.name==="host_request")return {transportRequestId:(t.arguments.request as {op:string}).op==="write"?id:readId};
     if(t.name==="execution_status")return t.arguments.requestId===id?status(write,id,"host.write",{path:write.path,changed:true,sha256:hash(write.content)}):status({op:"stat",path:write.path},readId,"host.read",{path:write.path,sha256:hash(write.content)});
     throw Error("Unexpected call");
   });
   const reservation={store,requestId:"operation-6"};
   expect(await new NativeCasClient(call,ctx).submit(write,reservation)).toMatchObject({kind:"verified-write"});
   expect(await new NativeCasClient(call,ctx).submit(write,reservation)).toMatchObject({kind:"verified-write"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request"&&(t.arguments.request as {op:string}).op==="write")).toHaveLength(1);
 });
});
