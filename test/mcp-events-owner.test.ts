import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { EventEmitter } from "node:events";
import type https from "node:https";
import { OwnerBuzzService, type BuzzRawEvent, type BuzzTransport } from "../extensions/runtime/buzz-service.js";
import { buildBuzzEnvelope } from "../extensions/runtime/buzz-message.js";
import { createOwnerEventRuntime } from "../extensions/runtime/mcp-events-owner.js";
import { EventLedger, EVENT_NAME } from "../extensions/runtime/mcp-events.js";
import { createApprovedWebhookDelivery } from "../extensions/runtime/mcp-events-egress.js";
import { createRegisteredWakeIngress } from "../extensions/runtime/mcp-events-ingress.js";
import { createWebhookSocketDelivery,startWebhookEgressSocket } from "../extensions/runtime/mcp-events-ipc.js";

const owner="oauth:"+ "a".repeat(64), queue="fa366f56-5bb0-4d73-ade7-1c32963bd717";
const chat={agentId:"chatgpt",agentLabel:"ChatGPT",device:null}, peer={agentId:"muse",agentLabel:"Muse",device:null};
const sender="a".repeat(64), receiver="b".repeat(64), eid="c".repeat(64), replyId="d".repeat(64);
const requestId="123e4567-e89b-42d3-a456-426614174099";
const taskId="RFM2612092319", date="2026-12-09T14:32:00.000Z";
const url="https://receiver.example.com/events", allowedHosts=new Set(["receiver.example.com"]);
const secret="whsec_"+Buffer.from("test-only-synthetic-signing-material").toString("base64");
const registry={version:1,bindings:[{subject:owner,agentName:"chatgpt",endpoint:chat,pubkey:receiver,channelId:queue,channels:[queue],peers:["muse"]}],peers:[{endpoint:peer,pubkey:sender},{endpoint:chat,pubkey:receiver}]};
let root:string, original:BuzzRawEvent, inbound:BuzzRawEvent[], active:boolean, enrolled:boolean, claimed:boolean, calls:number, buzz:OwnerBuzzService;
const tags=(pub:string)=>[["h",queue],["p",pub]];
const meta={title:"inert canary",sourceTitle:"fixture",kind:"REQUEST" as const,route:"COKA_NATIVE" as const,taskId,refs:[]};
beforeEach(()=>{
  root=mkdtempSync(join(tmpdir(),"owner-events-test-"));active=true;enrolled=true;claimed=true;calls=0;
  writeFileSync(join(root,"registry.json"),JSON.stringify(registry));
  const content=buildBuzzEnvelope({requestId,createdAt:date,from:peer,to:chat,meta}).display+"\n\nfixture only";
  original={id:eid,pubkey:sender,created_at:Date.parse(date)/1000,content,tags:tags(receiver)};
  inbound=[original];
  const transport:BuzzTransport={
    fetch:async()=>inbound,
    publish:async a=>{inbound.push({id:replyId,pubkey:receiver,created_at:Date.parse(date)/1000,content:a.content,tags:tags(sender)});return {eventId:replyId};}
  };
  buzz=new OwnerBuzzService({registryFile:join(root,"registry.json"),receiptsFile:join(root,"receipts.json"),wrapperPath:"/not-called",transport,now:()=>new Date(date)});
});
afterEach(()=>rmSync(root,{recursive:true,force:true}));
function runtime(){
  return createOwnerEventRuntime({buzz,store:new EventLedger(join(root,"event-ledger.json")),allowedHosts,activeGrant:async o=>active&&o===owner,
    enrolledReceiver:async(o,q)=>enrolled&&o===owner&&q===queue,admittedClaim:async e=>claimed&&e.eventId===eid&&e.requestId===requestId,
    deliver:async(_url,body)=>{calls++;const obj=JSON.parse(body.toString());return {status:204===obj.status?204:200,body:Buffer.from(JSON.stringify({challenge:obj.challenge}))};},
    now:()=>Date.parse(date)});
}
async function subscribe(r:ReturnType<typeof runtime>){
  return r.events.subscribe(owner,{name:EVENT_NAME,arguments:{queue_id:queue},delivery:{mode:"webhook",url,secret}});
}
test("discovery-only enrollment captures only authorized hostname without network or ledger mutation",async()=>{
  const audit=vi.spyOn(console,"info").mockImplementation(()=>{});
  const worker=vi.fn(async()=>{throw Error("must not deliver");});
  const ingress=createRegisteredWakeIngress({version:1,deviceId:"fixture-mac",owner,queue,mode:"discovery",callbackHosts:[]},
    id=>id==="fixture-mac"&&enrolled,worker);
  const store=new EventLedger(join(root,"discovery-ledger.json"));
  const r=createOwnerEventRuntime({...ingress.registration,buzz,store,activeGrant:async o=>active&&o===owner});
  const detach=ingress.registration.bindWake(r.onClaimedWake);
  const before=store.read();
  const params=(u:string,q=queue)=>({name:EVENT_NAME,arguments:{queue_id:q},delivery:{mode:"webhook",url:u,secret}});
  try{
    expect((await r.events.list(owner)).events).toHaveLength(1);
    expect((await r.events.list("other")).events).toHaveLength(0);
    await expect(r.events.subscribe("other",params(url))).rejects.toMatchObject({reason:"not_authorized"});
    await expect(r.events.subscribe(owner,params(url,"other"))).rejects.toMatchObject({reason:"not_authorized"});
    for(const bad of ["http://receiver.example.com/events","https://127.0.0.1/events","https://receiver.example.com/events?x=y","https://receiver.example.com:444/events"]){
      await expect(r.events.subscribe(owner,params(bad))).rejects.toThrow();
    }
    expect(audit).not.toHaveBeenCalled();
    await expect(r.events.subscribe(owner,params(url))).rejects.toMatchObject({code:-32015,reason:"callback_enrollment_required"});
    await expect(r.events.subscribe(owner,params(url))).rejects.toMatchObject({code:-32015,reason:"callback_enrollment_required"});
    expect(audit.mock.calls).toEqual([[JSON.stringify({event:"mcp_callback_enrollment_candidate",hostname:"receiver.example.com"})]]);
    await expect(ingress.onNotice("fixture-mac",{owner,queue,eventId:eid,requestId,occurredAt:date})).rejects.toThrow("not enrolled");
    expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"discovery_only",safeFallback:false});
    expect(await r.onPublishedReply(owner,eid,replyId,"ACK")).toBe("not_tracked");
    expect(store.read()).toEqual(before);
    expect(worker).not.toHaveBeenCalled();
    expect(()=>createRegisteredWakeIngress({version:1,deviceId:"fixture-mac",owner,queue,mode:"discovery",callbackHosts:[...allowedHosts]},()=>true)).toThrow();
    expect(()=>createRegisteredWakeIngress({version:1,deviceId:"fixture-mac",owner,queue,callbackHosts:[]},()=>true)).toThrow();
  }finally{detach();audit.mockRestore();}
});
test("registered host -> owner runtime -> real private IPC -> callback, single delivery",async()=>{
  const socket=join(root,"event.sock");
  const delivered:string[]=[];
  const worker=await startWebhookEgressSocket(allowedHosts,socket,async(_url,body)=>{
    const p=JSON.parse(body.toString());delivered.push(p.type??p.name);
    return p.type==="verification"?{status:200,body:Buffer.from(JSON.stringify({challenge:p.challenge}))}:{status:204,body:Buffer.alloc(0)};
  });
  const ingress=createRegisteredWakeIngress({version:1,deviceId:"fixture-mac",owner,queue,callbackHosts:[...allowedHosts]},
    id=>id==="fixture-mac"&&enrolled,createWebhookSocketDelivery(allowedHosts,socket));
  const r=createOwnerEventRuntime({...ingress.registration,buzz,store:new EventLedger(join(root,"wire-ledger.json")),activeGrant:async o=>active&&o===owner});
  const detach=ingress.registration.bindWake(r.onClaimedWake);
  const notice={owner,queue,eventId:eid,requestId,occurredAt:date};
  try{
    await subscribe(r);
    await expect(ingress.onNotice("wrong-device",notice)).rejects.toThrow("not enrolled");
    await expect(ingress.onNotice("fixture-mac",{...notice,queue:"123e4567-e89b-42d3-a456-426614174099"})).rejects.toThrow("not enrolled");
    await expect(ingress.onNotice("fixture-mac",{...notice,requestId:"123e4567-e89b-42d3-a456-426614174001"})).resolves.toMatchObject({state:"unclaimed",safeFallback:false});
    active=false;
    await expect(ingress.onNotice("fixture-mac",notice)).resolves.toMatchObject({state:"not_authorized",safeFallback:false});
    active=true;
    expect(await ingress.onNotice("fixture-mac",notice)).toEqual({eventId:eid,requestId,state:"delivered",safeFallback:false});
    expect(await ingress.onNotice("fixture-mac",notice)).toMatchObject({state:"delivered",safeFallback:false});
    expect(delivered).toEqual(["verification",EVENT_NAME]);
    const wrong=createWebhookSocketDelivery(allowedHosts,socket);
    await expect(wrong("https://not-approved.example.com/events",Buffer.from("{}"),{})).rejects.toThrow();
    await expect(wrong(url,Buffer.from(JSON.stringify({arbitrary:"data"})),{})).rejects.toThrow();
    detach();await expect(ingress.onNotice("fixture-mac",notice)).rejects.toThrow("not enrolled");
  }finally{detach();await worker.close();}
});
test("exclusive fallback reservation survives reconnect and later subscription",async()=>{
  const ingress=createRegisteredWakeIngress({version:1,deviceId:"fixture-mac",owner,queue,callbackHosts:[...allowedHosts]},
    ()=>true,async(_url,body)=>{calls++;const p=JSON.parse(body.toString());return {status:200,body:Buffer.from(JSON.stringify({challenge:p.challenge}))};});
  const storePath=join(root,"fallback-ledger.json");
  const create=()=>createOwnerEventRuntime({...ingress.registration,buzz,store:new EventLedger(storePath),activeGrant:async()=>true});
  let r=create(),detach=ingress.registration.bindWake(r.onClaimedWake);
  const notice={owner,queue,eventId:eid,requestId,occurredAt:date};
  expect(await ingress.onNotice("fixture-mac",notice)).toMatchObject({state:"no_unique_subscription",safeFallback:true});
  expect((await r.events.status(owner,eid)).state).toBe("fallback_committed");
  detach();r=create();detach=ingress.registration.bindWake(r.onClaimedWake);
  try{
    await subscribe(r);
    expect(await ingress.onNotice("fixture-mac",notice)).toMatchObject({state:"fallback_committed",safeFallback:false});
    expect(calls).toBe(1);
  }finally{detach();}
});
test("exact original request extracted through existing owner service",async()=>{
  expect(buzz.eventQueue(owner)).toBe(queue);
  expect(await buzz.eventRequestEvidence(owner,queue,eid)).toMatchObject({requestId,taskId,senderPubkey:sender,occurredAt:date});
  expect(await buzz.eventRequestEvidence("other",queue,eid)).toBeUndefined();
  expect(await buzz.eventRequestEvidence(owner,"other",eid)).toBeUndefined();
});
test("wrong sender/channel/recipient, duplicate and malformed event denied",async()=>{
  for(const bad of [{...original,pubkey:"e".repeat(64)},{...original,tags:[["h","wrong"],["p",receiver]]},{...original,tags:[["h",queue],["p",sender]]},{...original,content:original.content.replace(requestId.replaceAll("-",""),"not-canonical")}]){
    inbound=[bad];expect(await buzz.eventRequestEvidence(owner,queue,eid)).toBeUndefined();
  }
  inbound=[original,original];expect(await buzz.eventRequestEvidence(owner,queue,eid)).toBeUndefined();
});
test("canonical original rejects extra recipients, reply references and self",async()=>{
  for(const bad of [
    {...original,tags:[...tags(receiver),["p",receiver]]},
    {...original,tags:[...tags(receiver),["p",sender]]},
    {...original,tags:[...tags(receiver),["e",eid]]},
    {...original,pubkey:receiver}
  ]){
    inbound=[bad];
    expect(await buzz.eventRequestEvidence(owner,queue,eid)).toBeUndefined();
  }
});
test("fallback reservation revalidates claim and never releases revoked owner",async()=>{
  let reads=0;
  const make=(admittedClaim:()=>Promise<boolean>)=>createOwnerEventRuntime({
    buzz,store:new EventLedger(join(root,"revocation-ledger.json")),allowedHosts,
    activeGrant:async o=>active&&o===owner,
    enrolledReceiver:async(o,q)=>o===owner&&q===queue,
    admittedClaim,exclusiveFallback:true,
    deliver:async()=>{throw Error("unexpected callback");}
  });
  const r=make(async()=>++reads<3);
  expect(await r.onClaimedWake(owner,queue,eid)).toMatchObject({state:"no_unique_subscription",safeFallback:false});
  expect((await r.events.status(owner,eid)).state).toBe("accepted");
  const r2=make(async()=>true);
  const originalReserve=r2.events.reserveFallback.bind(r2.events);
  vi.spyOn(r2.events,"reserveFallback").mockImplementation(async(o,id)=>{
    const result=await originalReserve(o,id);active=false;return result;
  });
  const hint=vi.spyOn(buzz,"notifyClaimedInbox");
  expect(await r2.onClaimedWake(owner,queue,eid)).toMatchObject({state:"no_unique_subscription",safeFallback:false});
  expect(hint).not.toHaveBeenCalled();
  active=true;
  expect((await r2.events.status(owner,eid)).state).toBe("fallback_committed");
  hint.mockRestore();
});
test("registered consumer, active grant and common claim required",async()=>{
  const r=runtime();await subscribe(r);claimed=false;
  expect(await r.onClaimedWake(owner,queue,eid)).toMatchObject({state:"unclaimed",safeFallback:false});
  claimed=true;active=false;expect(await r.onClaimedWake(owner,queue,eid)).toMatchObject({state:"not_authorized"});
  active=true;enrolled=false;expect((await r.events.list(owner)).events).toHaveLength(0);expect(calls).toBe(1);
});
test("exact admission, separate actual reply receipt and publication verification",async()=>{
  const r=runtime();await subscribe(r);expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"delivered",safeFallback:false});
  await expect(r.onPublishedReply(owner,eid,replyId,"ACK")).rejects.toMatchObject({code:-32001});
  const ack=await buzz.reply(owner,{eventId:eid,requestId:"123e4567-e89b-42d3-a456-426614174001",body:"fixture ACK",meta:{...meta,kind:"ACK"}});
  expect(ack.eventId).toBe(replyId);
  expect(await r.onPublishedReply(owner,eid,replyId,"ACK")).toBe("acked");
  expect((await r.events.status(owner,eid)).ackedAt).toBe(Date.parse(date));
  expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"acked",safeFallback:false});
  expect(calls).toBe(2);
});
test("no subscription yields only advisory fallback before dispatch",async()=>{
  const r=runtime();expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"no_unique_subscription",safeFallback:true});expect(calls).toBe(0);
});
test("authorized claimed event hints only an active matching inbox wait, not another dispatch",async()=>{
  const r=runtime();
  inbound=[];
  vi.useFakeTimers();
  try{
    let done=false;
    const pending=buzz.wait(owner,{limit:5,waitMs:5000}).then(value=>{done=true;return value;});
    await vi.advanceTimersByTimeAsync(0);
    inbound=[original];claimed=false;
    expect(await r.onClaimedWake(owner,queue,eid)).toMatchObject({state:"unclaimed"});
    await vi.advanceTimersByTimeAsync(10);expect(done).toBe(false);
    claimed=true;active=false;
    expect(await r.onClaimedWake(owner,queue,eid)).toMatchObject({state:"not_authorized"});
    await vi.advanceTimersByTimeAsync(10);expect(done).toBe(false);
    active=true;
    expect(await r.onClaimedWake("other",queue,eid)).toMatchObject({state:"not_authorized"});
    await vi.advanceTimersByTimeAsync(10);expect(done).toBe(false);
    expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"no_unique_subscription",safeFallback:true});
    await vi.advanceTimersByTimeAsync(0);
    expect(done).toBe(true);
    expect(await pending).toMatchObject({earlyReturn:"owner_event_hint",messages:[{eventId:eid}]});
    expect(calls).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  }finally{vi.useRealTimers();}
});
test("claimed hint does not advance cursor or acknowledge an unread event",async()=>{
  const r=runtime();
  const cursor=Buffer.from(JSON.stringify({t:original.created_at,id:eid}),"utf8").toString("base64url");
  vi.useFakeTimers();
  try{
    let done=false;
    const pending=buzz.wait(owner,{cursor,limit:5,waitMs:500}).then(value=>{done=true;return value;});
    await vi.advanceTimersByTimeAsync(0);
    expect(await r.onClaimedWake(owner,queue,eid)).toEqual({state:"no_unique_subscription",safeFallback:true});
    await vi.advanceTimersByTimeAsync(10);expect(done).toBe(false);
    await vi.advanceTimersByTimeAsync(500);
    expect(await pending).toEqual({messages:[],nextCursor:cursor});
    expect(calls).toBe(0);
    expect(vi.getTimerCount()).toBe(0);
  }finally{vi.useRealTimers();}
});
test("egress pinned numeric address and TLS name, no redirect",async()=>{
  let options: any, sent:Buffer|undefined, count=0;
  const req=((opts:any,cb:any)=>{
    options=opts;count++;const request=new EventEmitter() as any;request.destroy=()=>{};
    request.end=(body:Buffer)=>{sent=body;const res=new EventEmitter() as any;res.statusCode=302;res.destroy=()=>{};cb(res);res.emit("data",Buffer.from("redirect"));res.emit("end");};return request;
  }) as typeof https.request;
  const deliver=createApprovedWebhookDelivery(allowedHosts,{resolve:async()=>["93.184.216.34"],request:req});
  const body=Buffer.from('{"fixture":1}');
  const headers={"Content-Type":"application/json","webhook-id":"fixture","webhook-timestamp":"1800000000","webhook-signature":"v1,fixture","X-MCP-Subscription-Id":"sub_fixture"};
  expect(await deliver(url,body,headers)).toMatchObject({status:302});expect(count).toBe(1);expect(sent).toEqual(body);
  expect(options).toMatchObject({hostname:"93.184.216.34",servername:"receiver.example.com",port:443,method:"POST",rejectUnauthorized:true,agent:false,headers:{Host:"receiver.example.com","Content-Length":String(body.length)}});
  const privateDelivery=createApprovedWebhookDelivery(allowedHosts,{resolve:async()=>["93.184.216.34","10.0.0.1"],request:req});
  await expect(privateDelivery(url,body,headers)).rejects.toThrow();expect(count).toBe(1);
});
