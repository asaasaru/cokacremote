import {createHash} from "node:crypto";
import {describe,it,expect,vi} from "vitest";
import {NativeReadClient,type AuthenticatedCall,type ReadRequest} from "../src/native-read-client.js";
const context={projectId:"test-project",deviceId:"test-device",subjectId:"test-principal"};
const id="12345678-1234-4234-8234-123456789012";
const request:ReadRequest={op:"stat",path:"/synthetic/file"};
function status(r:ReadRequest=request){
 return {completionScope:"operation",request:{requestId:id,subjectId:context.subjectId,deviceId:context.deviceId,projectId:context.projectId,backend:"agentcore.native",capability:"host.read",status:"completed",nativeRequest:r,actionDigest:createHash("sha256").update(JSON.stringify(r)).digest("hex"),result:{testsPassed:true,output:"fixture"}}};
}
function fixture(r:ReadRequest=request){
 const call=vi.fn<AuthenticatedCall>(async t=>{
   if(t.name==="execution_preflight")return {structuredContent:{decision:"ALLOW",projectId:context.projectId,deviceId:context.deviceId}};
   if(t.name==="host_request")return {structuredContent:{transportRequestId:id,status:"completed"}};
   if(t.name==="execution_status")return {content:[{type:"text",text:JSON.stringify(status(r))}]};
   throw Error("unexpected call");
 });
 return {call,client:new NativeReadClient(call,context)};
}
describe("authenticated read-only Native compatibility client",()=>{
 it.each([{op:"stat",path:"/synthetic/file"},{op:"read",path:"/synthetic/file",offset:0,maxBytes:1024},{op:"list_dir",path:"/synthetic",depth:1,limit:10}] as ReadRequest[])("submits once and checks exact original $op receipt",async r=>{
   const {call,client}=fixture(r);
   expect(await client.submit(r)).toMatchObject({kind:"observed",observation:{state:"succeeded"},automaticReplay:false});
   expect(call.mock.calls.map(([t])=>t.name)).toEqual(["execution_preflight","host_request","execution_status"]);
   expect(call.mock.calls[1]?.[0].arguments).toEqual({projectId:context.projectId,request:r});
 });
 it.each(["DENY","APPROVAL_REQUIRED","UNKNOWN"])("does not submit when preflight is %s",async decision=>{
   const call=vi.fn<AuthenticatedCall>(async()=>({decision,projectId:context.projectId,deviceId:context.deviceId}));
   expect(await new NativeReadClient(call,context).submit(request)).toMatchObject({kind:"not-admitted"});
   expect(call).toHaveBeenCalledTimes(1);
 });
 it.each([{op:"read",path:"/synthetic/file",offset:0,maxBytes:131072},{op:"list_dir",path:"/synthetic",depth:3,limit:500}] as ReadRequest[])("preserves existing Native maximum for $op",async r=>{
   const {call,client}=fixture(r);
   expect(await client.submit(r)).toMatchObject({kind:"observed",observation:{state:"succeeded"}});
   expect(call.mock.calls[1]?.[0].arguments).toEqual({projectId:context.projectId,request:r});
 });
 it.each([{op:"read",path:"/synthetic/file",offset:0,maxBytes:131073},{op:"list_dir",path:"/synthetic",depth:3,limit:501}] as ReadRequest[])("retains existing Native upper bound for $op",async r=>{
   const {call,client}=fixture(r);
   await expect(client.submit(r)).rejects.toThrow("Unsupported");
   expect(call).not.toHaveBeenCalled();
 });
 it.each([
   [{op:"read",path:"/synthetic/file"},{op:"read",path:"/synthetic/file"}],
   [{op:"read",path:"/synthetic/file",maxBytes:1024},{op:"read",path:"/synthetic/file",maxBytes:1024}],
   [{op:"list_dir"},{op:"list_dir",path:".",depth:1,limit:200}],
   [{op:"list_dir",path:"/synthetic",limit:500},{op:"list_dir",path:"/synthetic",depth:1,limit:500}],
 ] as [ReadRequest,ReadRequest][])("accepts existing optional read/list parameters %#",async(input,canonical)=>{
   const {call,client}=fixture(canonical);
   expect(await client.submit(input)).toMatchObject({kind:"observed",observation:{state:"succeeded"}});
   expect(call.mock.calls[1]?.[0].arguments).toEqual({projectId:context.projectId,request:canonical});
 });
 it("never retries an ambiguous submission",async()=>{
   const {call,client}=fixture();
   call.mockImplementationOnce(async()=>({decision:"ALLOW",projectId:context.projectId,deviceId:context.deviceId}))
       .mockRejectedValueOnce(Error("lost response"));
   expect(await client.submit(request)).toEqual({kind:"submission-unknown",automaticReplay:false});
   expect(call).toHaveBeenCalledTimes(2);
 });
 it("observes a known receipt without submitting",async()=>{
   const {call,client}=fixture();
   expect(await client.observe(id,request)).toMatchObject({kind:"observed",observation:{state:"succeeded"}});
   expect(call.mock.calls.map(([t])=>t.name)).toEqual(["execution_status"]);
 });
 it.each(["subjectId","deviceId","projectId","actionDigest","requestId","capability","backend"] as const)("rejects wrong receipt %s",async field=>{
   const call=vi.fn<AuthenticatedCall>(async()=>({...status(),request:{...status().request,[field]:"wrong"}}));
   expect(await new NativeReadClient(call,context).observe(id,request)).toEqual({kind:"receipt-unverified",requestId:id,automaticReplay:false});
 });
 it("rejects a different action even with valid hash",async()=>{
   const {client}=fixture({op:"stat",path:"/synthetic/other"});
   expect(await client.observe(id,request)).toMatchObject({kind:"receipt-unverified"});
 });
 it("reports pending state and can reobserve without a second dispatch",async()=>{
   const {call,client}=fixture();
   call.mockImplementationOnce(async()=>({decision:"ALLOW",projectId:context.projectId,deviceId:context.deviceId}))
       .mockImplementationOnce(async()=>({transportRequestId:id,status:"leased"}))
       .mockImplementationOnce(async()=>({...status(),request:{...status().request,status:"leased",result:undefined}}));
   expect(await client.submit(request)).toMatchObject({kind:"observed",observation:{state:"running"}});
   expect(await client.observe(id,request)).toMatchObject({kind:"observed",observation:{state:"succeeded"}});
   expect(call.mock.calls.filter(([t])=>t.name==="host_request")).toHaveLength(1);
 });
 it("rejects mutations and wildcard scope without calling the transport",async()=>{
   const {call,client}=fixture();
   await expect(client.submit({op:"write",path:"x"} as never)).rejects.toThrow("Unsupported");
   expect(()=>new NativeReadClient(call,{...context,projectId:"*"})).toThrow();
   expect(call).not.toHaveBeenCalled();
 });
});
