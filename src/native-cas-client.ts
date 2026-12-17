/** Existing authenticated Native CAS & filesystem mutation adapter. No new authority or replay. */
import {createHash} from "node:crypto";
import {NativeReadClient,record,unpack,sameRequest,isReceiptId,type AuthenticatedCall,type RegisteredReadContext} from "./native-read-client.js";
import {submitNativeOnce,type NativeSubmissionReservation} from "./native-submission.js";
export type CasWrite = {op:"write";path:string;content:string;expectedSha256:string;createParents?:boolean;approvalRequestId?:string};
export type NativeMutationRequest =
  | CasWrite
  | {op:"patch";path:string;target:string;replacement:string;replaceAll?:boolean;expectedSha256:string;approvalRequestId?:string}
  | {op:"mkdir";path:string;parents?:boolean;approvalRequestId?:string}
  | {op:"copy"|"move";source:string;destination:string;overwrite?:boolean;approvalRequestId?:string}
  | {op:"trash"|"clean_cache";paths:string[];approvalRequestId?:string};
export type CasOutcome =
 | {kind:"not-admitted";category:"provider_denial"|"transport_failure";reason?:string;decision?:string;approval?:Record<string,unknown>;automaticReplay:false}
 | {kind:"submission-unknown";automaticReplay:false}
 | {kind:"pending"|"unverified";requestId:string;automaticReplay:false}
 | {kind:"verified-write";requestId:string;readbackRequestId:string;sha256:string;automaticReplay:false}
 | {kind:"verified-mutation";requestId:string;result:Record<string,unknown>;automaticReplay:false};
const hash=(text:string)=>createHash("sha256").update(text,"utf8").digest("hex");
const validPath=(p:unknown):p is string=>typeof p==="string"&&p.length>=1&&p.length<=2048;
const optApproval=(id:unknown):Record<string,string>=>{
  if(id===undefined)return {};
  if(typeof id!=="string"||!isReceiptId(id))throw Error("Invalid approvalRequestId");
  return {approvalRequestId:id};
};
function validate(r:NativeMutationRequest):NativeMutationRequest {
 const app=optApproval(r?.approvalRequestId);
 if(r?.op==="write"){
   if(!validPath(r.path)||typeof r.content!=="string"||Buffer.byteLength(r.content,"utf8")>262144||
      !/^(absent|[a-f0-9]{64})$/.test(r.expectedSha256)||(r.createParents!==undefined&&typeof r.createParents!=="boolean"))
     throw Error("Invalid CAS write");
   return {op:"write",path:r.path,content:r.content,expectedSha256:r.expectedSha256,...(r.createParents===undefined?{}:{createParents:r.createParents}),...app};
 }
 if(r?.op==="patch"){
   if(!validPath(r.path)||typeof r.target!=="string"||r.target.length<1||r.target.length>65536||
      typeof r.replacement!=="string"||Buffer.byteLength(r.replacement,"utf8")>131072||
      !/^[a-f0-9]{64}$/.test(r.expectedSha256)||(r.replaceAll!==undefined&&typeof r.replaceAll!=="boolean"))
     throw Error("Invalid CAS patch");
   return {op:"patch",path:r.path,target:r.target,replacement:r.replacement,expectedSha256:r.expectedSha256,...(r.replaceAll===undefined?{}:{replaceAll:r.replaceAll}),...app};
 }
 if(r?.op==="mkdir"){
   if(!validPath(r.path)||(r.parents!==undefined&&typeof r.parents!=="boolean"))throw Error("Invalid mkdir");
   return {op:"mkdir",path:r.path,...(r.parents===undefined?{}:{parents:r.parents}),...app};
 }
 if(r?.op==="copy"||r?.op==="move"){
   if(!validPath(r.source)||!validPath(r.destination)||(r.overwrite!==undefined&&typeof r.overwrite!=="boolean"))
     throw Error("Invalid copy/move");
   return {op:r.op,source:r.source,destination:r.destination,...(r.overwrite===undefined?{}:{overwrite:r.overwrite}),...app};
 }
 if(r?.op==="trash"||r?.op==="clean_cache"){
   const max=r.op==="trash"?200:50;
   if(!Array.isArray(r.paths)||r.paths.length<1||r.paths.length>max||!r.paths.every(validPath))
     throw Error("Invalid path list");
   return {op:r.op,paths:[...r.paths],...app};
 }
 throw Error("Invalid CAS write");
}
function output(value:unknown):Record<string,unknown>|undefined{
 const result=record(value);
 if(result?.testsPassed!==true||typeof result.output!=="string")return;
 try{return record(JSON.parse(result.output))}catch{return}
}
export class NativeCasClient {
 private readonly context:RegisteredReadContext;
 private readonly reader:NativeReadClient;
 constructor(private readonly call:AuthenticatedCall,context:RegisteredReadContext){
   this.context=Object.freeze({...context});this.reader=new NativeReadClient(call,this.context);
 }
 async submit(input:NativeMutationRequest,reservation?:NativeSubmissionReservation):Promise<CasOutcome>{
   const request=validate(input),args={projectId:this.context.projectId,request};
   try{
     const p=unpack(await this.call({name:"execution_preflight",arguments:args}));
     if(p.decision!=="ALLOW"||p.projectId!==this.context.projectId||p.deviceId!==this.context.deviceId){
       const approval=isReceiptId(p.approvalRequestId)?{approvalRequestId:p.approvalRequestId,...(typeof p.approvalUrl==="string"?{approvalUrl:p.approvalUrl}:{})}:undefined;
       return {kind:"not-admitted",category:"provider_denial",...(typeof p.reason==="string"?{reason:p.reason}:{}),...(typeof p.decision==="string"?{decision:p.decision}:{}),...(approval?{approval}:{}),automaticReplay:false};
     }
   }catch{return {kind:"not-admitted",category:"transport_failure",reason:"preflight-unavailable",automaticReplay:false}}
   let result:Record<string,unknown>;
   try{result=await submitNativeOnce(this.call,this.context,request,reservation)}
   catch{return {kind:"submission-unknown",automaticReplay:false}}
   if(result.decision==="APPROVAL_REQUIRED"&&isReceiptId(result.approvalRequestId)){
     return {kind:"not-admitted",category:"provider_denial",decision:"APPROVAL_REQUIRED",reason:typeof result.reason==="string"?result.reason:"approval-required",approval:result,automaticReplay:false};
   }
   if(!isReceiptId(result.transportRequestId))return {kind:"submission-unknown",automaticReplay:false};
   return this.observe(result.transportRequestId,request);
 }
 /** Original mutation receipt + fresh authorized readback. No mutation dispatch. */
 async observe(requestId:string,input:NativeMutationRequest):Promise<CasOutcome>{
   const request=validate(input);
   if(!isReceiptId(requestId))throw Error("Invalid original receipt ID");
   const uncertain={kind:"unverified",requestId,automaticReplay:false} as const;
   let status:Record<string,unknown>;
   try{status=unpack(await this.call({name:"execution_status",arguments:{requestId,responseDetail:"core"}}))}
   catch{return uncertain}
   const job=record(status.request),native=record(job?.nativeRequest);
   if(!job||!sameRequest(native,request)||job.requestId!==requestId||
      job.subjectId!==this.context.subjectId||job.deviceId!==this.context.deviceId||
      job.projectId!==this.context.projectId||job.backend!=="agentcore.native"||job.capability!=="host.write"||
      hash(JSON.stringify(native))!==job.actionDigest)return uncertain;
   if(job.status==="queued"||job.status==="leased")return {kind:"pending",requestId,automaticReplay:false};
   const receipt=output(job.result);
   if(status.completionScope!=="operation"||job.status!=="completed"||!receipt)return uncertain;
   if(request.op==="write"||request.op==="patch"){
     const expected=request.op==="write"?hash(request.content):(typeof receipt.after_sha256==="string"?receipt.after_sha256:typeof receipt.sha256==="string"?receipt.sha256:undefined);
     if(receipt.changed!==true||!expected||!/^[a-f0-9]{64}$/.test(expected)||(request.op==="write"&&receipt.sha256!==expected)||typeof receipt.path!=="string")return uncertain;
     const readback=await this.reader.submit({op:"stat",path:request.path});
     if(readback.kind!=="observed"||readback.observation.state!=="succeeded")return uncertain;
     const actual=output(readback.result);
     if(actual?.sha256!==expected||actual.path!==receipt.path)return uncertain;
     return {kind:"verified-write",requestId,readbackRequestId:readback.requestId,sha256:expected,automaticReplay:false};
   }
   return {kind:"verified-mutation",requestId,result:receipt,automaticReplay:false};
 }
}
