import { createHash } from "node:crypto";
import * as z from "zod/v4";
import type { AgentCoreJob } from "./agentcore-types.js";

export type ResponseDetail = "full" | "core";
export const responseDetailSchema = z.enum(["full","core"]).optional().describe("Response detail; full restores all input echoes/diagnostics.");
export function resolveResponseDetail(requested?:ResponseDetail):ResponseDetail {
  // This is a presentation profile only; every MCP tool and authorization path stays registered.
  return requested ?? (process.env.COKA_TOOL_PROFILE === "full" ? "full" : "core");
}
const verifiedSuccess=(job:Pick<AgentCoreJob,"status"|"result">|undefined)=>
  job?.status==="completed" && job.result?.testsPassed===true &&
  !job.result.errorCode && !job.result.errorMessage && !job.result.deniedActions?.length;

type Omission={field:string;bytes:number;sha256:string};
function omitLargeString(record:Record<string,unknown>,key:string,field:string,omissions:Omission[]) {
  const value=record[key];
  if(typeof value!=="string" || Buffer.byteLength(value)<512) return;
  omissions.push({field,bytes:Buffer.byteLength(value),sha256:createHash("sha256").update(value).digest("hex")});
  delete record[key];
}
function trimNativeEcho(request:Record<string,unknown>,prefix:string,omissions:Omission[]) {
  if(request.approvalRequestId)return;
  if(request.op==="exec" && Array.isArray(request.args) && request.args.every(a=>typeof a==="string")){
    const bytes=JSON.stringify(request.args);
    if(Buffer.byteLength(bytes)>=1024){
      omissions.push({field:prefix+".args",bytes:Buffer.byteLength(bytes),
        sha256:createHash("sha256").update(bytes).digest("hex")});
      delete request.args;
    }
  }
  if(request.op==="write")omitLargeString(request,"content",prefix+".content",omissions);
  if(request.op==="patch"){
    omitLargeString(request,"target",prefix+".target",omissions);
    omitLargeString(request,"replacement",prefix+".replacement",omissions);
  }
  if(request.op==="pipeline" && Array.isArray(request.steps)){
    request.steps=request.steps.map((step,index)=>{
      if(!step||typeof step!=="object")return step;
      const copy={...step};
      trimNativeEcho(copy,prefix+".steps["+index+"]",omissions);
      return copy;
    });
  }
}

/** Only a verified, non-uncertain Native success is eligible. Never mutate
 * broker state, actual output, approval-bound argv, receipts, approval evidence or completion hints.
 * Full detail remains available on the same owned request. */
export function compactExecutionReply(data:Record<string,unknown>,detail?:ResponseDetail):Record<string,unknown> {
  const job=data.request as AgentCoreJob|undefined;
  if(resolveResponseDetail(detail)==="full" || !verifiedSuccess(job) ||
      job?.backend!=="agentcore.native" || data.uncertainExecution===true ||
      data.waitComplete===false || data.mustContinueInSameTurn===true ||
      data.automaticReplay===true || job.cancelRequested===true) return data;
  if(job.principalApproval || job.otpCommandApproval || job.otpWriteApproval || job.cokaReleaseApproval ||
      job.nativeRequest?.approvalRequestId || data.approvalReview || data.approvalRequestId ||
      data.decision==="APPROVAL_REQUIRED" || data.error || data.errorCode) return data;
  const omissions:Omission[]=[];
  const request:Record<string,unknown>={...job};
  if(job.nativeRequest){
    const native={...job.nativeRequest};
    trimNativeEcho(native,"request.nativeRequest",omissions);
    request.nativeRequest=native;
  }
  // Keep the request identity, complete output, test evidence, deadlines and
  // all actual continuation flags. Drop only redundant null recovery diagnostics.
  const out:Record<string,unknown>={...data,request};
  if(data.uncertainExecution===false && data.recoveryAction===null)delete out.recoveryAction;
  if(!omissions.length && Object.keys(out).length===Object.keys(data).length)return data;
  if(!omissions.length)return {...out,responseDetail:"core"};
  return {...out,responseDetail:"core",omittedInputEchoes:omissions,
    omittedInputBytes:omissions.reduce((n,item)=>n+item.bytes,0),
    detailLookup:{tool:"execution_status",requestId:job.requestId,responseDetail:"full"}};

}

/** An active/pending approval is never compacted. Only after its exact
 * original execution is verified do we remove duplicate review identity fields. */
export function compactApprovalReply(data:Record<string,unknown>,detail?:ResponseDetail):Record<string,unknown> {
  if(resolveResponseDetail(detail)==="full" || data.status!=="approved" ||
     data.grantStatus==="active" || data.automaticReplay===true ||
     !["live_job","retained_terminal"].includes(String(data.receiptSource)))return data;
  const receipt=data.executionReceipt as Record<string,unknown>|undefined;
  if(receipt?.status!=="completed" || receipt.testsPassed!==true ||
     receipt.requestId!==data.transportRequestId)return data;
  const review=data.approvalReview as Record<string,unknown>|undefined;
  if(!review || typeof review!=="object")return data;
  const compact={...review};
  for(const key of ["requestId","scopeDigest","expiresAt"]){
    if(data[key]!==undefined && compact[key]===data[key])delete compact[key];
  }
  if(Object.keys(compact).length===Object.keys(review).length)return data;
  return {...data,approvalReview:compact,responseDetail:"core"};
}
