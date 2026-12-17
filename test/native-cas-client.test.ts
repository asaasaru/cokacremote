import {createHash} from "node:crypto";
import {describe,it,expect,vi} from "vitest";
import {NativeCasClient,type CasWrite} from "../src/native-cas-client.js";
import type {AuthenticatedCall} from "../src/native-read-client.js";
const hash=(s:string)=>createHash("sha256").update(s).digest("hex");
const ctx={projectId:"fixture",deviceId:"fixture-device",subjectId:"fixture-user"};
const id="12345678-1234-4234-8234-123456789012",rid="12345678-1234-4234-8234-123456789013";
const req:CasWrite={op:"write",path:"/fixture/marker",content:"test 한글\n",expectedSha256:"absent"};
const read={op:"stat",path:req.path};
function status(native:object,requestId:string,capability:string,result:object,state="completed"){
 return {completionScope:"operation",request:{requestId,subjectId:ctx.subjectId,deviceId:ctx.deviceId,projectId:ctx.projectId,backend:"agentcore.native",capability,status:state,nativeRequest:native,actionDigest:hash(JSON.stringify(native)),result:{testsPassed:true,output:JSON.stringify(result)}}};
}
const writeResult={path:req.path,changed:true,sha256:hash(req.content)};
const statResult={path:req.path,sha256:hash(req.content),size:Buffer.byteLength(req.content)};
function fixture(){
 const call=vi.fn<AuthenticatedCall>(async t=>{
   if(t.name==="execution_preflight")return {decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId};
   if(t.name==="host_request")return {transportRequestId:(t.arguments.request as {op:string}).op==="write"?id:rid};
   if(t.name==="execution_status")return t.arguments.requestId===id?status(req,id,"host.write",writeResult):status(read,rid,"host.read",statResult);
   throw Error("unexpected call");
 });
 return {call,client:new NativeCasClient(call,ctx)};
}
describe("authenticated CAS write with independent readback",()=>{
 it("submits exactly once and verifies the original write and fresh file hash",async()=>{
   const {call,client}=fixture();
   expect(await client.submit(req)).toEqual({kind:"verified-write",requestId:id,readbackRequestId:rid,sha256:hash(req.content),automaticReplay:false});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request"&&(t.arguments.request as {op:string}).op==="write")).toHaveLength(1);
 });
 it("preserves the existing optional createParents field in admission, dispatch and receipt",async()=>{
   const input={...req,createParents:true};
   const {call,client}=fixture();
   call.mockResolvedValueOnce({decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId})
       .mockResolvedValueOnce({transportRequestId:id})
       .mockResolvedValueOnce(status(input,id,"host.write",writeResult));
   expect(await client.submit(input)).toMatchObject({kind:"verified-write"});
   expect(call.mock.calls[0]?.[0].arguments.request).toEqual(input);
   expect(call.mock.calls[1]?.[0].arguments.request).toEqual(input);
 });
 it("never submits write again when observing a known receipt",async()=>{
   const {call,client}=fixture();
   expect(await client.observe(id,req)).toMatchObject({kind:"verified-write"});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request").map(([t])=>(t.arguments.request as {op:string}).op)).toEqual(["stat"]);
 });
 it("honors existing approval requirements",async()=>{
   const {call,client}=fixture();call.mockResolvedValueOnce({decision:"APPROVAL_REQUIRED"});
   expect(await client.submit(req)).toMatchObject({kind:"not-admitted"});expect(call).toHaveBeenCalledTimes(1);
 });
 it("does not retry a lost submission response",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce({decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId}).mockRejectedValueOnce(Error("lost"));
   expect(await client.submit(req)).toMatchObject({kind:"submission-unknown",automaticReplay:false});expect(call).toHaveBeenCalledTimes(2);
 });
 it("keeps a queued write pending without a second dispatch",async()=>{
   const {call,client}=fixture();call.mockResolvedValueOnce(status(req,id,"host.write",writeResult,"leased"));
   expect(await client.observe(id,req)).toMatchObject({kind:"pending"});expect(call).toHaveBeenCalledTimes(1);
 });
 it("rejects a mismatched write receipt even when its result hash is valid",async()=>{
   const {call,client}=fixture();call.mockResolvedValueOnce(status({...req,content:"different"},id,"host.write",writeResult));
   expect(await client.observe(id,req)).toMatchObject({kind:"unverified"});expect(call).toHaveBeenCalledTimes(1);
 });
 it("does not verify a successful receipt when file readback differs",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce(status(req,id,"host.write",writeResult))
       .mockResolvedValueOnce({decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId})
       .mockResolvedValueOnce({transportRequestId:rid})
       .mockResolvedValueOnce(status(read,rid,"host.read",{...statResult,sha256:hash("changed")}));
   expect(await client.observe(id,req)).toMatchObject({kind:"unverified",automaticReplay:false});
 });
 it("rejects missing CAS preimage before contacting transport",async()=>{
   const {call,client}=fixture();await expect(client.submit({...req,expectedSha256:""})).rejects.toThrow("Invalid CAS");expect(call).not.toHaveBeenCalled();
 });
});
