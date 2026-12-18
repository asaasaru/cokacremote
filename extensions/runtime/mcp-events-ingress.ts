/** Default-off production wiring for an explicitly enrolled existing host.
 * Device authentication remains in agentcore-http. The host must hold the
 * shared signed WakeRouter claim; gateway independently verifies the inbox.
 * Trust boundary: an authenticated enrolled device asserts that claim.
 * This process does not independently read the host's admission database.
 */
import { constants, openSync, fstatSync, readFileSync, closeSync } from "node:fs";
import * as z from "zod/v4";
import { callbackHosts, createWebhookSocketDelivery } from "./mcp-events-ipc.js";
import type { ClaimEvidence, OwnerEventRegistration } from "./mcp-events-owner.js";
import type { Delivery } from "./mcp-events.js";
const owner=z.string().regex(/^oauth:[a-f0-9]{64}$/);
const queue=z.uuid();
const device=z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/);
const enrollment=z.strictObject({version:z.literal(1),deviceId:device,owner,queue,mode:z.enum(["delivery","discovery"]).optional(),callbackHosts:z.array(z.string()).max(8)})
  .refine(e=>e.mode==="discovery"?e.callbackHosts.length===0:e.callbackHosts.length>0,"invalid event enrollment mode");
const notice=z.strictObject({owner,queue,eventId:z.string().regex(/^[a-f0-9]{64}$/),requestId:z.uuid(),occurredAt:z.iso.datetime({offset:true})});
export type WakeEnrollment=z.infer<typeof enrollment>;
export function readWakeEnrollment(file:string):WakeEnrollment{
  const fd=openSync(file,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const s=fstatSync(fd);
    if(!s.isFile()||s.size>8192||(s.uid!==0&&s.uid!==process.getuid?.())||(s.mode&0o022)!==0)throw Error("unsafe event enrollment");
    return enrollment.parse(JSON.parse(readFileSync(fd,"utf8")));
  }finally{closeSync(fd);}
}
type Wake=Parameters<OwnerEventRegistration["bindWake"]>[0];
export function createRegisteredWakeIngress(raw:WakeEnrollment,activeDevice:(id:string)=>boolean,
  delivery?:Delivery){
  const e=enrollment.parse(raw);
  const discovery=e.mode==="discovery";
  const allowedHosts=discovery?new Set<string>():callbackHosts(e.callbackHosts);
  const observedHosts=new Set<string>();
  let wake:Wake|undefined;
  const inFlight=new Map<string,ClaimEvidence>();
  const enrolled=(o:string,q:string)=>o===e.owner&&q===e.queue&&activeDevice(e.deviceId);
  const registration:OwnerEventRegistration={
    allowedHosts,
    enrolledReceiver:async(o,q)=>enrolled(o,q),
    admittedClaim:async c=>{
      const p=inFlight.get(c.eventId);
      return enrolled(c.owner,c.queue)&&!!p&&p.owner===c.owner&&p.queue===c.queue&&
        p.requestId===c.requestId&&p.occurredAt===c.occurredAt;
    },
    deliver:discovery?async()=>{throw Error("discovery cannot deliver");}:delivery??createWebhookSocketDelivery(allowedHosts),
    ...(discovery?{discoveryOnly:(hostname:string)=>{
      if(observedHosts.has(hostname)||observedHosts.size>=8)return;
      observedHosts.add(hostname);
      console.info(JSON.stringify({event:"mcp_callback_enrollment_candidate",hostname}));
    }}:{}),
    exclusiveFallback:true,
    bindWake:fn=>{
      if(wake)throw Error("event ingress already attached");
      wake=fn;
      return ()=>{if(wake===fn)wake=undefined;};
    }
  };
  return {
    registration,
    async onNotice(deviceId:string,rawNotice:unknown){
      const n=notice.parse(rawNotice);
      if(discovery||deviceId!==e.deviceId||!enrolled(n.owner,n.queue)||!wake)throw Error("event ingress not enrolled");
      if(inFlight.has(n.eventId)||inFlight.size>=32)throw Error("event ingress busy");
      inFlight.set(n.eventId,n);
      try{
        const result=await wake(n.owner,n.queue,n.eventId);
        return {eventId:n.eventId,requestId:n.requestId,state:result.state,safeFallback:result.safeFallback};
      }finally{inFlight.delete(n.eventId);}
    }
  };
}
