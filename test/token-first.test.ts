import {expect,test} from "vitest";
import {compactExecutionReply as compact} from "../extensions/runtime/response-profile.js";
const data={request:{requestId:"fixture",backend:"agentcore.native",status:"completed",
  nativeRequest:{op:"exec",executable:"python3",args:["-c","가".repeat(3000)]},
  result:{testsPassed:true,output:"OK"}},canReportCompletion:false,uncertainExecution:false};
test("core trims only redundant command echo, with full readback",()=>{
 const raw=JSON.stringify(data);
 const short=compact(data,"core");
 expect(short.request).toMatchObject({result:data.request.result,nativeRequest:{executable:"python3"}});
 expect(short.detailLookup).toEqual({requestId:"fixture",responseDetail:"full",tool:"execution_status"});
 expect(short.canReportCompletion).toBe(false);
 expect(Buffer.byteLength(JSON.stringify(short))).toBeLessThan(Buffer.byteLength(raw)/5);
 expect(JSON.stringify(compact(data,"full"))).toBe(raw);
});
test("pending, errors, uncertain and protected data stay complete",()=>{
 for(const delta of [{status:"failed"},{status:"leased"},{otpCommandApproval:{}},{principalApproval:{}},
 {cancelRequested:true},{result:{testsPassed:false}},{backend:"other"}]){
   const input={...data,request:{...data.request,...delta}};
   expect(compact(input,"core")).toBe(input);
 }
 for(const delta of [{uncertainExecution:true},{mustContinueInSameTurn:true},{approvalReview:{}},{waitComplete:false},{errorCode:"ERR"}]){
   const input={...data,...delta};
   expect(compact(input,"core")).toBe(input);
 }
});
test("batch step diagnostics and output preserved",()=>{
 const input={...data,request:{...data.request,nativeRequest:{op:"pipeline",steps:[data.request.nativeRequest,{op:"stat",path:"a"}]}}};
 expect(compact(input,"core").omittedInputEchoes).toMatchObject([{field:"request.nativeRequest.steps[0].args"}]);
 expect(compact(input,"full")).toBe(input);
});

test("missing metrics never imply zero and approval-bound args survive",()=>{
 const input={...data,request:{...data.request,nativeRequest:{...data.request.nativeRequest,approvalRequestId:"fixture"}}};
 expect(compact(input,"core")).toBe(input);
 expect(compact(data,"core")).not.toHaveProperty("llm_tokens");
});
