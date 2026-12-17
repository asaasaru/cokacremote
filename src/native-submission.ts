/** Durable local submission reservation. Existing authenticated provider owns admission and execution. */
import {createHash} from "node:crypto";
import {unpack,isReceiptId,type AuthenticatedCall,type RegisteredReadContext} from "./native-read-client.js";
import type {ReceiptStore} from "./receipt-store.js";
export interface NativeSubmissionReservation {
  /** Owner-supplied private DB and stable operation ID, not an authorization grant. */
  store:ReceiptStore;
  requestId:string;
}
function canonical(value:unknown):unknown {
  if(Array.isArray(value))return value.map(canonical);
  if(value&&typeof value==="object")
    return Object.fromEntries(Object.entries(value).sort(([a],[b])=>a<b?-1:a>b?1:0).map(([k,v])=>[k,canonical(v)]));
  return value;
}
/** Call only after exact upstream preflight. Never retry an ambiguous submission.
 * Reservation commits before dispatch; only an actual response can bind a provider ID.
 * A crash before binding remains unresolved, not permission to execute again. */
export async function submitNativeOnce(
  call:AuthenticatedCall,context:RegisteredReadContext,request:object,reservation?:NativeSubmissionReservation,
):Promise<Record<string,unknown>> {
  const args={projectId:context.projectId,request};
  if(!reservation)return unpack(await call({name:"host_request",arguments:args}));
  const identity={requestId:reservation.requestId,subject:context.subjectId,device:context.deviceId,
    digest:createHash("sha256").update(JSON.stringify(canonical(args))).digest("hex")};
  const {store}=reservation;
  const accepted=store.recordAccepted(identity);
  if(!accepted.inserted){
    const original=store.providerReceipt(identity);
    return original?{transportRequestId:original}:{};
  }
  const response=unpack(await call({name:"host_request",arguments:args}));
  if(isReceiptId(response.transportRequestId))store.bindProviderReceipt(identity,response.transportRequestId);
  return response;
}
