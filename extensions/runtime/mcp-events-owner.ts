/** RFM2612092319 production-side ownership adapter. This does not enroll
 * a client, grant a capability or start a listener. The existing authenticated
 * wake consumer must be bound by the operator before any invocation. */
import { EventLedger, McpEvents, type Delivery, type VerifiedAdmission } from "./mcp-events.js";
import type { OwnerBuzzService } from "./buzz-service.js";

export type ClaimEvidence = Readonly<{owner:string;queue:string;eventId:string;requestId:string;occurredAt:string}>;
export interface OwnerEventOptions {
  buzz:OwnerBuzzService;
  store:EventLedger;
  allowedHosts:ReadonlySet<string>;
  /** Exact current OAuth grant and operator-enrolled receiver, not labels. */
  activeGrant:(subject:string)=>Promise<boolean>;
  enrolledReceiver:(subject:string,queue:string)=>Promise<boolean>;
  /** Existing shared WakeRouter's durable claimed admission. No new claim. */
  admittedClaim:(e:ClaimEvidence)=>Promise<boolean>;
  /** Operator-approved narrow callback transport. Never arbitrary fetch. */
  deliver:Delivery;
  now?:()=>number;
  /** Production registered ingress reserves fallback durably before releasing the original consumer. */
  exclusiveFallback?:boolean;
  /** Explicit operator enrollment probe: no event delivery or state changes. */
  discoveryOnly?: (hostname:string)=>void;
}
/** Startup registration belongs to an already authorized external consumer.
 * bindWake must attach to the existing signed/claimed event callback only.
 * No new IPC endpoint or identity is created by this contract. */
export interface OwnerEventRegistration extends Omit<OwnerEventOptions,"buzz"|"store"|"activeGrant"> {
  bindWake:(deliver:(owner:string,queue:string,eventId:string)=>Promise<{state:string;safeFallback:boolean}>)=>()=>void;
}
export function createOwnerEventRuntime(o:OwnerEventOptions){
  if(!o.allowedHosts.size&&!o.discoveryOnly)throw new Error("callback host enrollment missing");
  if(o.discoveryOnly&&o.allowedHosts.size)throw new Error("discovery cannot enable delivery");
  const authorized=async(owner:string,queue:string)=>o.buzz.eventQueue(owner)===queue&&
    await o.activeGrant(owner)&&await o.enrolledReceiver(owner,queue);
  const exact=async(e:VerifiedAdmission)=>{
    if(!await authorized(e.owner,e.queue))return false;
    const source=await o.buzz.eventRequestEvidence(e.owner,e.queue,e.eventId);
    if(!source||source.requestId!==e.requestId||source.occurredAt!==e.occurredAt)return false;
    return await o.admittedClaim({owner:e.owner,queue:e.queue,eventId:e.eventId,requestId:e.requestId,occurredAt:e.occurredAt});
  };
  const events=new McpEvents({
    store:o.store,allowedHosts:o.allowedHosts,authorize:authorized,
    discover:async owner=>{
      const q=o.buzz.eventQueue(owner);return !!q&&await authorized(owner,q);
    },
    admitted:exact,
    verifyReply:async(e,r,kind)=>await authorized(e.owner,e.queue)&&await o.buzz.eventReplyEvidence(e,r,kind),
    deliver:o.deliver,now:o.now,discoveryOnly:o.discoveryOnly
  });
  return {
    events,
    /** Only a registered consumer already holding the original wake claim
     * can enter here. Route choice belongs to that consumer; no parallel
     * browser wake or fallback on an ambiguous dispatch. */
    async onClaimedWake(owner:string,queue:string,eventId:string){
      if(o.discoveryOnly)return {state:"discovery_only",safeFallback:false};
      if(!await authorized(owner,queue))return {state:"not_authorized",safeFallback:false};
      const src=await o.buzz.eventRequestEvidence(owner,queue,eventId);
      if(!src)return {state:"unverified_original",safeFallback:false};
      const e:VerifiedAdmission={owner,queue,eventId,requestId:src.requestId,occurredAt:src.occurredAt,kind:"REQUEST"};
      if(!await o.admittedClaim(e))return {state:"unclaimed",safeFallback:false};
      await events.accept(e);
      const state=await events.dispatch(owner,eventId);
      const reserved=state==="no_unique_subscription"&&(o.exclusiveFallback
        ? await events.reserveFallback(owner,eventId) : await events.mayFallback(owner,eventId));
      // Revocation after reservation cannot release the old route. Leave the
      // durable reservation for reconciliation rather than granting fallback.
      const safeFallback=reserved&&await authorized(owner,queue);
      // A read hint for an already active inbox wait, not another dispatch.
      if(safeFallback){
        o.buzz.notifyClaimedInbox(owner,queue,eventId,src.occurredAt);
      }
      return {state,safeFallback};
    },
    /** Called only after authenticated buzz_reply publishes an exact ACK or
     * RESULT. Existing proof checks original task+receipt+relay publication. */
    async onPublishedReply(owner:string,originalEventId:string,replyEventId:string,kind:"ACK"|"RESULT"){
      if(o.discoveryOnly)return "not_tracked";
      if(!events.hasOriginal(owner,originalEventId))return "not_tracked";
      return events.observeReply(owner,originalEventId,replyEventId,kind);
    }
  };
}
