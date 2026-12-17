import {createHash} from "node:crypto";
import {describe,it,expect,vi} from "vitest";
import {NativeExecClient,type NativeExecRequest} from "../src/native-exec-client.js";
import type {AuthenticatedCall} from "../src/native-read-client.js";
const ctx={subjectId:"fixture-user",deviceId:"fixture-device",projectId:"fixture-project"};
const id="12345678-1234-4234-8234-123456789012";
const req:NativeExecRequest={op:"exec",executable:"node",args:["--version"],timeoutSec:15};
const success={testsPassed:true,output:JSON.stringify({returncode:0,timedOut:false,cancelled:false,stdout:"v22.fixture"})};
function status(native:NativeExecRequest=req,extra:Record<string,unknown>={}){
 return {completionScope:"operation",request:{...ctx,requestId:id,backend:"agentcore.native",capability:"host.exec",nativeRequest:structuredClone(native),actionDigest:createHash("sha256").update(JSON.stringify(native)).digest("hex"),status:"completed",result:success,...extra}};
}
function fixture(native=req){
 const call=vi.fn<AuthenticatedCall>(async t=>{
   if(t.name==="execution_preflight")return {decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId};
   if(t.name==="host_request")return {transportRequestId:id};
   if(t.name==="execution_status")return status(native);
   throw Error("unexpected call");
 });
 return {call,client:new NativeExecClient(call,ctx)};
}
describe("authenticated Native argv adapter",()=>{
 it("verifies the original command and independently parsed argv",async()=>{
   const {call,client}=fixture();
   expect(await client.submit(req)).toMatchObject({kind:"verified-exec",requestId:id,automaticReplay:false});
   expect(call.mock.calls.map(([t])=>t.name)).toEqual(["execution_preflight","host_request","execution_status"]);
 });
 it("preserves existing empty argv default",async()=>{
   const input={op:"exec",executable:"git"} as const;
   const {call,client}=fixture({...input,args:[]});
   expect(await client.submit(input)).toMatchObject({kind:"verified-exec"});
   expect(call.mock.calls[1]?.[0].arguments.request).toEqual({...input,args:[]});
 });
 it.each(["DENY","APPROVAL_REQUIRED","REGISTRATION_REQUIRED"])("does not dispatch on %s",async decision=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce({decision,projectId:ctx.projectId,deviceId:ctx.deviceId});
   expect(await client.submit(req)).toMatchObject({kind:"not-admitted",reason:decision});
   expect(call).toHaveBeenCalledTimes(1);
 });
 it("does not resend after an unknown response",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce({decision:"ALLOW",projectId:ctx.projectId,deviceId:ctx.deviceId}).mockRejectedValueOnce(Error("lost"));
   expect(await client.submit(req)).toMatchObject({kind:"submission-unknown",automaticReplay:false});
   expect(call).toHaveBeenCalledTimes(2);
 });
 it("observes a pending receipt without resubmission",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce(status(req,{status:"leased"}));
   expect(await client.observe(id,req)).toMatchObject({kind:"pending"});
   expect(await client.observe(id,req)).toMatchObject({kind:"verified-exec"});
   expect(call.mock.calls.every(([t])=>t.name==="execution_status")).toBe(true);
 });
 it.each(["subjectId","deviceId","projectId","actionDigest","capability","backend","requestId"])("rejects mismatched %s",async field=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce(status(req,{[field]:"different"}));
   expect(await client.observe(id,req)).toMatchObject({kind:"receipt-unverified"});
 });
 it("does not accept a different command even with a valid digest",async()=>{
   const {client}=fixture({...req,args:["--help"]});
   expect(await client.observe(id,req)).toMatchObject({kind:"receipt-unverified"});
 });
 it("does not claim success on contradictory command output",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce(status(req,{result:{...success,output:JSON.stringify({returncode:1,timedOut:false,cancelled:false})}}));
   expect(await client.observe(id,req)).toMatchObject({kind:"receipt-unverified"});
 });
 it("reports a bound failure without replay",async()=>{
   const {call,client}=fixture();
   call.mockResolvedValueOnce(status(req,{status:"failed",result:{testsPassed:false}}));
   expect(await client.observe(id,req)).toMatchObject({kind:"verified-failure",automaticReplay:false});
 });
});
