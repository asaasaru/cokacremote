/** Existing authenticated Native CAS adapter. No new authority or replay. */
import {createHash} from "node:crypto";
import {NativeReadClient,record,unpack,sameRequest,isReceiptId,type AuthenticatedCall,type RegisteredReadContext} from "./native-read-client.js";
import {submitNativeOnce,type NativeSubmissionReservation} from "./native-submission.js";
export interface CasWrite {op:"write";path:string;content:string;expectedSha256:string;createParents?:boolean}
export type CasOutcome =
 | {kind:"not-admitted"|"submission-unknown";automaticReplay:false}
 | {kind:"pending"|"unverified";requestId:string;automaticReplay:false}
 | {kind:"verified-write";requestId:string;readbackRequestId:string;sha256:string;automaticReplay:false};
const hash=(text:string)=>createHash("sha256").update(text,"utf8").digest("hex");
function validate(r:CasWrite):CasWrite {
 if(r?.op!=="write"||typeof r.path!=="string"||!r.path||r.path.length>2048||
    typeof r.content!=="string"||Buffer.byteLength(r.content,"utf8")>262144||
    !/^(absent|[a-f0-9]{64})$/.test(r.expectedSha256)||
    (r.createParents!==undefined&&typeof r.createParents!=="boolean"))throw Error("Invalid CAS write");
 return {op:"write",path:r.path,content:r.content,expectedSha256:r.expectedSha256,...(r.createParents===undefined?{}:{createParents:r.createParents})};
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
 async submit(input:CasWrite,reservation?:NativeSubmissionReservation):Promise<CasOutcome>{
   const request=validate(input),args={projectId:this.context.projectId,request};
   try{
     const p=unpack(await this.call({name:"execution_preflight",arguments:args}));
     if(p.decision!=="ALLOW"||p.projectId!==this.context.projectId||p.deviceId!==this.context.deviceId)
       return {kind:"not-admitted",automaticReplay:false};
   }catch{return {kind:"not-admitted",automaticReplay:false}}
   let result:Record<string,unknown>;
   try{result=await submitNativeOnce(this.call,this.context,request,reservation)}
   catch{return {kind:"submission-unknown",automaticReplay:false}}
   if(!isReceiptId(result.transportRequestId))return {kind:"submission-unknown",automaticReplay:false};
   return this.observe(result.transportRequestId,request);
 }
 /** Original mutation receipt + fresh authorized readback. No mutation dispatch. */
 async observe(requestId:string,input:CasWrite):Promise<CasOutcome>{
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
   const receipt=output(job.result),expected=hash(request.content);
   if(status.completionScope!=="operation"||job.status!=="completed"||receipt?.changed!==true||
      receipt.sha256!==expected||typeof receipt.path!=="string")return uncertain;
   const readback=await this.reader.submit({op:"stat",path:request.path});
   if(readback.kind!=="observed"||readback.observation.state!=="succeeded")return uncertain;
   const actual=output(readback.result);
   if(actual?.sha256!==expected||actual.path!==receipt.path)return uncertain;
   return {kind:"verified-write",requestId,readbackRequestId:readback.requestId,sha256:expected,automaticReplay:false};
 }
}
