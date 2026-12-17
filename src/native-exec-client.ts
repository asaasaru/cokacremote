/** Existing authenticated Native argv execution; no local shell or new authority. */
import {createHash} from "node:crypto";
import {record,unpack,sameRequest,isReceiptId,type AuthenticatedCall,type RegisteredReadContext} from "./native-read-client.js";
import {submitNativeOnce,type NativeSubmissionReservation} from "./native-submission.js";

export interface NativeExecRequest {
 op:"exec"; executable:string; args?:string[]; timeoutSec?:number;
}
export type NativeExecOutcome =
 | {kind:"not-admitted";reason:string;automaticReplay:false}
 | {kind:"submission-unknown";automaticReplay:false}
 | {kind:"pending"|"receipt-unverified";requestId:string;automaticReplay:false}
 | {kind:"verified-exec"|"verified-failure";requestId:string;result:unknown;automaticReplay:false};

function normalize(r:NativeExecRequest):NativeExecRequest {
 if(r?.op!=="exec"||typeof r.executable!=="string"||!r.executable||r.executable.length>256||
    (r.args!==undefined&&(!Array.isArray(r.args)||r.args.length>64||r.args.some(a=>typeof a!=="string"||a.length>20000)))||
    (r.timeoutSec!==undefined&&(!Number.isSafeInteger(r.timeoutSec)||r.timeoutSec<1||r.timeoutSec>3600)))
    throw Error("Invalid Native argv request");
 // Existing provider owns executable, project scope, approval and operation policy.
 return {op:"exec",executable:r.executable,args:[...(r.args??[])],...(r.timeoutSec===undefined?{}:{timeoutSec:r.timeoutSec})};
}
export class NativeExecClient {
 private readonly ctx:RegisteredReadContext;
 constructor(private readonly call:AuthenticatedCall,ctx:RegisteredReadContext){
   if(!ctx.subjectId||!ctx.deviceId||!ctx.projectId||ctx.projectId==="*")throw Error("Explicit registered identity required");
   this.ctx=Object.freeze({...ctx});
 }
 async submit(input:NativeExecRequest,reservation?:NativeSubmissionReservation):Promise<NativeExecOutcome>{
   const request=normalize(input),args={projectId:this.ctx.projectId,request};
   let pre;
   try{pre=unpack(await this.call({name:"execution_preflight",arguments:args}))}
   catch{return {kind:"not-admitted",reason:"preflight-unavailable",automaticReplay:false}}
   if(pre.decision!=="ALLOW"||pre.projectId!==this.ctx.projectId||pre.deviceId!==this.ctx.deviceId)
      return {kind:"not-admitted",reason:["DENY","APPROVAL_REQUIRED","REGISTRATION_REQUIRED"].includes(String(pre.decision))?String(pre.decision):"preflight-not-exact-allow",automaticReplay:false};
   let response;
   try{response=await submitNativeOnce(this.call,this.ctx,request,reservation)}
   catch{return {kind:"submission-unknown",automaticReplay:false}}
   if(!isReceiptId(response.transportRequestId))return {kind:"submission-unknown",automaticReplay:false};
   return this.observe(response.transportRequestId,request);
 }
 async observe(requestId:string,input:NativeExecRequest):Promise<NativeExecOutcome>{
   const request=normalize(input);
   if(!isReceiptId(requestId))throw Error("Invalid original receipt ID");
   const uncertain={kind:"receipt-unverified",requestId,automaticReplay:false} as const;
   let status;
   try{status=unpack(await this.call({name:"execution_status",arguments:{requestId,responseDetail:"core"}}))}
   catch{return uncertain}
   const job=record(status.request),native=record(job?.nativeRequest),result=record(job?.result);
   if(!job||!sameRequest(native,request)||job.requestId!==requestId||
      job.subjectId!==this.ctx.subjectId||job.deviceId!==this.ctx.deviceId||job.projectId!==this.ctx.projectId||
      job.backend!=="agentcore.native"||job.capability!=="host.exec"||
      createHash("sha256").update(JSON.stringify(native)).digest("hex")!==job.actionDigest)return uncertain;
   if(job.status==="queued"||job.status==="leased")return {kind:"pending",requestId,automaticReplay:false};
   if(status.completionScope!=="operation")return uncertain;
   if(job.status==="failed"&&result?.testsPassed===false)return {kind:"verified-failure",requestId,result,automaticReplay:false};
   if(job.status!=="completed"||result?.testsPassed!==true||typeof result.output!=="string")return uncertain;
   let output;
   try{output=record(JSON.parse(result.output))}catch{return uncertain}
   if(output?.returncode!==0||output.timedOut!==false||output.cancelled!==false)return uncertain;
   return {kind:"verified-exec",requestId,result,automaticReplay:false};
 }
}
