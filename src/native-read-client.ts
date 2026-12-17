/**
 * Migration client for the existing authenticated Native API. The caller
 * supplies an already-authenticated MCP connection and a trusted registered
 * identity. No new tokens, grants, listener, or mutation interface.
 */
import { createHash } from "node:crypto";
import { projectNativeReadObservation } from "./native-receipt-observer.js";
import type { ExecutionObservation } from "./receipt-coordinator.js";

export type ReadRequest =
  | {op:"stat";path:string}
  | {op:"read";path:string;offset?:number;maxBytes?:number}
  | {op:"list_dir";path?:string;depth?:number;limit?:number};
export interface RegisteredReadContext {
  readonly projectId:string;
  readonly deviceId:string;
  readonly subjectId:string;
}
export type AuthenticatedCall = (request:{name:string;arguments:Record<string,unknown>})=>Promise<unknown>;
type RecordValue = Record<string,unknown>;
export function record(x:unknown):RecordValue | undefined {
  return x!==null && typeof x==="object" && !Array.isArray(x) ? x as RecordValue : undefined;
}
export function unpack(value:unknown):RecordValue {
  const outer=record(value);
  if(!outer||outer.isError===true) throw Error("Native tool returned an error");
  if(record(outer.structuredContent)) return record(outer.structuredContent)!;
  if(Array.isArray(outer.content)) {
    for(const part of outer.content) {
      const item=record(part);
      if(item?.type==="text"&&typeof item.text==="string") {
        const parsed=record(JSON.parse(item.text));
        if(parsed) return parsed;
      }
    }
    throw Error("No structured Native tool response");
  }
  return outer;
}
function validatedRead(request:ReadRequest):ReadRequest {
  if(!request)throw Error("Unsupported read operation");
  // Preserve existing optional fields and server defaults; path authority remains upstream.
  const path=request.op==="list_dir"&&request.path===undefined?".":request.path;
  if(typeof path!=="string"||!path||path.length>2048)throw Error("Invalid read path");
  if(request.op==="stat")return {op:"stat",path};
  if(request.op==="read"&&(request.offset===undefined||(Number.isSafeInteger(request.offset)&&request.offset>=0))&&
     (request.maxBytes===undefined||(Number.isSafeInteger(request.maxBytes)&&request.maxBytes>=1&&request.maxBytes<=131072)))
    return {op:"read",path,...(request.offset===undefined?{}:{offset:request.offset}),...(request.maxBytes===undefined?{}:{maxBytes:request.maxBytes})};
  if(request.op==="list_dir"){
    const depth=request.depth===undefined?1:request.depth,limit=request.limit===undefined?200:request.limit;
    if(Number.isSafeInteger(depth)&&depth>=1&&depth<=3&&Number.isSafeInteger(limit)&&limit>=1&&limit<=500)
      return {op:"list_dir",path,depth,limit};
  }
  throw Error("Unsupported read operation");
}
export function sameRequest(a:RecordValue|undefined,b:object):boolean {
  if(!a)return false;
  const expected=Object.entries(b);
  return Object.keys(a).length===expected.length&&expected.every(([k,v])=>a[k]===v);
}
export function isReceiptId(id:unknown):id is string {
  return typeof id==="string"&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(id);
}
export type NativeReadOutcome =
 | {kind:"not-admitted";reason:string;automaticReplay:false}
 | {kind:"submission-unknown";automaticReplay:false}
 | {kind:"receipt-unverified";requestId:string;automaticReplay:false}
 | {kind:"observed";requestId:string;observation:ExecutionObservation;result?:unknown;automaticReplay:false};

export class NativeReadClient {
  private readonly ctx:RegisteredReadContext;
  constructor(private readonly call:AuthenticatedCall, context:RegisteredReadContext) {
    if(!context.projectId||context.projectId==="*"||!context.deviceId||!context.subjectId)
      throw Error("Explicit registered read identity required");
    this.ctx=Object.freeze({...context});
  }

  /** Submit once. Lost response without an ID stays unknown; do not auto-replay. */
  async submit(input:ReadRequest):Promise<NativeReadOutcome> {
    const request=validatedRead(input);
    const args={projectId:this.ctx.projectId,request};
    let pre:RecordValue;
    try{pre=unpack(await this.call({name:"execution_preflight",arguments:args}));}
    catch{return {kind:"not-admitted",reason:"preflight-unavailable",automaticReplay:false};}
    if(pre.decision!=="ALLOW"||pre.projectId!==this.ctx.projectId||pre.deviceId!==this.ctx.deviceId)
      return {kind:"not-admitted",reason:"preflight-not-exact-allow",automaticReplay:false};
    let response:RecordValue;
    try{response=unpack(await this.call({name:"host_request",arguments:args}));}
    catch{return {kind:"submission-unknown",automaticReplay:false};}
    if(!isReceiptId(response.transportRequestId))return {kind:"submission-unknown",automaticReplay:false};
    return this.observe(response.transportRequestId,request);
  }

  /** Resume by querying the original receipt. Never dispatches. */
  async observe(requestId:string,input:ReadRequest):Promise<NativeReadOutcome> {
    const expected=validatedRead(input);
    if(!isReceiptId(requestId))throw Error("Invalid original receipt ID");
    const unverified={kind:"receipt-unverified",requestId,automaticReplay:false} as const;
    let response:RecordValue;
    try{response=unpack(await this.call({name:"execution_status",arguments:{requestId,responseDetail:"core"}}));}
    catch{return unverified}
    const job=record(response.request), native=record(job?.nativeRequest);
    if(!job||!sameRequest(native,expected)||job.requestId!==requestId||
       job.subjectId!==this.ctx.subjectId||job.deviceId!==this.ctx.deviceId||
       job.projectId!==this.ctx.projectId||job.backend!=="agentcore.native"||job.capability!=="host.read"||
       typeof job.actionDigest!=="string"||
       createHash("sha256").update(JSON.stringify(native)).digest("hex")!==job.actionDigest)
      return unverified;
    const binding={transportRequestId:requestId,actionDigest:job.actionDigest,subjectId:this.ctx.subjectId,deviceId:this.ctx.deviceId,projectId:this.ctx.projectId};
    const observation=projectNativeReadObservation({requestId,digest:job.actionDigest,subject:this.ctx.subjectId,device:this.ctx.deviceId},binding,response);
    return {kind:"observed",requestId,observation,...(observation.state==="succeeded"?{result:job.result}:{}),automaticReplay:false};
  }
}
