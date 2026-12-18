import { afterEach, beforeEach, expect, test } from "vitest";
import { mkdtempSync, rmSync, statSync, symlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash, createHmac } from "node:crypto";
import { registerMcpEvents, EventLedger, McpEvents, EVENT_NAME, pinnedCallback, type Delivery, type VerifiedAdmission } from "../extensions/runtime/mcp-events.js";
import { createServices,createMcpServer } from "../src/mcp-server.js";
import { loadConfig } from "../src/config.js";
import { startHttpServer } from "../src/http-server.js";
import type { AddressInfo } from "node:net";

const KEY="whsec_"+Buffer.from("synthetic-test-only-signing-material").toString("base64");
const KEY2="whsec_"+Buffer.from("synthetic-test-only-rotated-material").toString("base64");
const HOSTS=new Set(["receiver.example.com"]);
const URL="https://receiver.example.com/events";
const owner="fixture-owner", queue="fixture-inbox", eventId="a".repeat(64), replyId="b".repeat(64);
let root:string, now:number, allowed:boolean, verified:boolean, mode:string;
let calls:{url:string;body:Buffer;headers:Record<string,string>}[];
let service:McpEvents;
const e=():VerifiedAdmission=>({owner,queue,eventId,requestId:"req-1",kind:"REQUEST",occurredAt:new Date(now).toISOString()});
const params=(secret=KEY,ttlMs?:number)=>({name:EVENT_NAME,arguments:{queue_id:queue},delivery:{mode:"webhook",url:URL,secret},cursor:null,...(ttlMs===undefined?{}:{ttlMs})});
const unParams=()=>({name:EVENT_NAME,arguments:{queue_id:queue},delivery:{mode:"webhook",url:URL}});
const make=(who=owner)=>{
  const deliver:Delivery=async(url,body,headers)=>{
    calls.push({url,body,headers});const p=JSON.parse(body.toString());
    if(p.type==="verification")return {status:200,body:Buffer.from(JSON.stringify({challenge:mode==="bad"?"wrong":p.challenge}))};
    if(mode==="timeout")throw new Error("timeout");
    return {status:mode==="410"?410:mode==="413"?413:204,body:Buffer.alloc(0)};
  };
  return new McpEvents({store:new EventLedger(join(root,"events.json")),allowedHosts:HOSTS,
    authorize:(o,q)=>allowed&&o===who&&q===queue,discover:o=>allowed&&o===who,admitted:r=>verified&&r.eventId===eventId&&r.requestId==="req-1",verifyReply:(_,rid)=>verified&&rid===replyId,deliver,now:()=>now});
};
beforeEach(()=>{root=mkdtempSync(join(tmpdir(),"coka-event-fixture-"));now=1800000000000;allowed=true;verified=true;mode="ok";calls=[];service=make();});
afterEach(()=>rmSync(root,{recursive:true,force:true}));
test("catalog scopes and subscribe verifies exact callback HMAC",async()=>{
  expect((await service.list(owner)).events).toHaveLength(1);expect((await service.list("other")).events).toHaveLength(0);
  const sub=await service.subscribe(owner,params());
  const c=calls[0]!, stamp=c.headers["webhook-timestamp"],mid=c.headers["webhook-id"];
  const expected=createHmac("sha256",Buffer.from(KEY.slice(6),"base64")).update(Buffer.concat([Buffer.from(mid+"."+stamp+"."),c.body])).digest("base64");
  expect(c.headers["webhook-signature"]).toBe("v1,"+expected);expect(c.headers["X-MCP-Subscription-Id"]).toBe(sub.id);
  expect(statSync(join(root,"events.json")).mode&0o077).toBe(0);
});
test("one active wake endpoint per owner and queue; explicit switch after unsubscribe",async()=>{
  const first=await service.subscribe(owner,params());
  const alternative=params();alternative.delivery.url=URL+"/alternative";
  await expect(service.subscribe(owner,alternative)).rejects.toMatchObject({reason:"wake_subscription_conflict"});
  expect(calls).toHaveLength(1);
  expect((await service.subscribe(owner,params())).id).toBe(first.id);
  await service.unsubscribe(owner,unParams());
  const second=await service.subscribe(owner,alternative);
  expect(second.id).not.toBe(first.id);
  await service.accept(e());
  expect(await service.dispatch(owner,eventId)).toBe("delivered");
  expect(calls.at(-1)?.url).toBe(alternative.delivery.url);
});
test("concurrent different wake endpoints admit only one; existing conflicting records never dispatch",async()=>{
  const alternative=params();alternative.delivery.url=URL+"/alternative";
  const results=await Promise.allSettled([service.subscribe(owner,params()),service.subscribe(owner,alternative)]);
  expect(results.filter(r=>r.status==="fulfilled")).toHaveLength(1);
  expect(results.filter(r=>r.status==="rejected")).toHaveLength(1);
  const store=new EventLedger(join(root,"events.json"));
  const existing=store.read().subs[0]!;
  store.update(l=>{l.subs.push({...existing,id:"sub_"+"f".repeat(64),url:URL+"/legacy-conflict"});});
  const restored=make();
  await restored.accept(e());
  const before=calls.length;
  expect(await restored.dispatch(owner,eventId)).toBe("wake_subscription_conflict");
  expect(calls).toHaveLength(before);
});
test("bad challenge and scope do not persist subscriptions",async()=>{
  mode="bad";await expect(service.subscribe(owner,params())).rejects.toMatchObject({code:-32015});
  await expect(service.subscribe("other",params())).rejects.toMatchObject({code:-32001});
  expect(calls).toHaveLength(1);
});
test("secure pinned IPv4 rejects all private answers, invalid hosts and rebinding",async()=>{
  for(const url of ["http://receiver.example.com","https://127.0.0.1","https://other.example.com","https://user@receiver.example.com","https://receiver.example.com/?a=1","https://receiver.example.com:444"]){
    await expect(pinnedCallback(url,HOSTS,async()=>["93.184.216.34"])).rejects.toThrow();
  }
  await expect(pinnedCallback(URL,HOSTS,async()=>["93.184.216.34","10.0.0.1"])).rejects.toThrow();
  expect(await pinnedCallback(URL,HOSTS,async()=>["93.184.216.34"])).toMatchObject({address:"93.184.216.34",servername:"receiver.example.com",host:"receiver.example.com",port:443});
  await expect(pinnedCallback(URL,HOSTS,async()=>["127.0.0.1"])).rejects.toThrow();
});
test("refresh same id, finite TTL, dual-sign rotation and expiry",async()=>{
  const a=await service.subscribe(owner,params());const b=await service.subscribe(owner,params(KEY2,1000));expect(a.id).toBe(b.id);
  await service.accept(e());await service.dispatch(owner,eventId);expect(calls.at(-1)!.headers["webhook-signature"]!.split(" ")).toHaveLength(2);
  expect(b.refreshBefore).toBe(new Date(now+1000).toISOString());
});
test("same callback verification proof is bounded, scoped to exact key and invalidated on unsubscribe",async()=>{
  const a=await service.subscribe(owner,params());
  expect((await service.subscribe(owner,params())).id).toBe(a.id);
  expect(calls).toHaveLength(1);
  now+=240000;await service.subscribe(owner,params());expect(calls).toHaveLength(1);
  now+=60001;await service.subscribe(owner,params());expect(calls).toHaveLength(2);
  await service.subscribe(owner,params(KEY2));expect(calls).toHaveLength(3);
  await service.unsubscribe(owner,unParams());
  await service.subscribe(owner,params(KEY2));expect(calls).toHaveLength(4);
});
test("unsubscribe invalidates pending verification before it can restore subscription",async()=>{
  let entered!:()=>void, release!:()=>void;
  const seen=new Promise<void>(resolve=>{entered=resolve;});
  const wait=new Promise<void>(resolve=>{release=resolve;});
  const store=new EventLedger(join(root,"pending-events.json"));
  const deliver:Delivery=async(_url,body)=>{
    const message=JSON.parse(body.toString());
    entered();await wait;
    return {status:200,body:Buffer.from(JSON.stringify({challenge:message.challenge}))};
  };
  const candidate=new McpEvents({store,allowedHosts:HOSTS,authorize:()=>true,discover:()=>true,admitted:()=>true,verifyReply:()=>true,deliver,now:()=>now});
  const subscribing=candidate.subscribe(owner,params());
  const rejected=expect(subscribing).rejects.toMatchObject({reason:"subscription_cancelled"});
  await seen;
  await candidate.unsubscribe(owner,unParams());
  release();
  await rejected;
  expect(store.read().subs).toHaveLength(0);
});
test.each(["unsubscribe","expiry","revocation"])("%s during awaited admission prevents any application webhook",async(change)=>{
  let entered!:()=>void, release!:()=>void;
  const seen=new Promise<void>(resolve=>{entered=resolve;});
  const wait=new Promise<void>(resolve=>{release=resolve;});
  let hold=false,applicationCalls=0;
  const store=new EventLedger(join(root,"race-events.json"));
  const deliver:Delivery=async(_url,body)=>{
    const message=JSON.parse(body.toString());
    if(message.type==="verification")return {status:200,body:Buffer.from(JSON.stringify({challenge:message.challenge}))};
    applicationCalls++;return {status:204,body:Buffer.alloc(0)};
  };
  const candidate=new McpEvents({store,allowedHosts:HOSTS,authorize:()=>allowed,discover:()=>allowed,
    admitted:async()=>{if(hold){entered();await wait;}return true;},verifyReply:()=>true,deliver,now:()=>now});
  await candidate.subscribe(owner,params(KEY,1000));await candidate.accept(e());
  hold=true;const dispatching=candidate.dispatch(owner,eventId);await seen;
  if(change==="unsubscribe")await candidate.unsubscribe(owner,unParams());
  else if(change==="expiry")now+=1001;
  else allowed=false;
  release();
  expect(await dispatching).toBe("uncertain");
  expect(applicationCalls).toBe(0);
  allowed=true;
  expect(await candidate.dispatch(owner,eventId)).toBe("uncertain");
});
test("expired/revoked/unsubscribed stop delivery",async()=>{
  await service.subscribe(owner,params(KEY,1000));await service.accept(e());now+=1001;
  expect(await service.dispatch(owner,eventId)).toBe("no_unique_subscription");
  await service.subscribe(owner,params());allowed=false;await expect(service.dispatch(owner,eventId)).rejects.toMatchObject({code:-32001});
  allowed=true;await service.unsubscribe(owner,unParams());await service.unsubscribe(owner,unParams());
  expect(await service.dispatch(owner,eventId)).toBe("no_unique_subscription");
});
test("verified request only, no reply loop, no duplicate dispatch",async()=>{
  await service.subscribe(owner,params());for(const kind of ["ACK","RESULT","PROGRESS","APPROVAL"])expect(await service.accept({...e(),kind})).toBe("ignored");
  verified=false;await expect(service.accept(e())).rejects.toMatchObject({code:-32001});verified=true;
  expect(await service.accept(e())).toBe("accepted");expect(await service.accept(e())).toBe("accepted");
  const both=await Promise.all([service.dispatch(owner,eventId),service.dispatch(owner,eventId)]);
  expect(both).toContain("delivered");expect(calls).toHaveLength(2);
  expect((await service.status(owner,eventId)).state).toBe("delivered");
  expect(await service.mayFallback(owner,eventId)).toBe(false);
});
test("verified model ACK separate from HTTP, reject fake reply and persist on restart",async()=>{
  await service.subscribe(owner,params());await service.accept(e());await service.dispatch(owner,eventId);
  expect((await service.status(owner,eventId)).ackedAt).toBeUndefined();
  await expect(service.observeReply(owner,eventId,"c".repeat(64),"ACK")).rejects.toMatchObject({code:-32001});
  expect(await service.observeReply(owner,eventId,replyId,"ACK")).toBe("acked");
  service=make();expect(await service.dispatch(owner,eventId)).toBe("acked");expect(calls).toHaveLength(2);
  expect((await service.status(owner,eventId)).ackedAt).toBe(now);
});
test("timeout remains uncertain; verified late ACK is reconciled; no fallback replay",async()=>{
  await service.subscribe(owner,params());await service.accept(e());mode="timeout";
  expect(await service.dispatch(owner,eventId)).toBe("uncertain");expect(await service.mayFallback(owner,eventId)).toBe(false);
  expect(await service.dispatch(owner,eventId)).toBe("uncertain");expect(calls).toHaveLength(2);
  expect(await service.observeReply(owner,eventId,replyId,"ACK")).toBe("acked");
});
test("410/413 terminal and cannot retry",async()=>{
  await service.subscribe(owner,params());await service.accept(e());mode="410";
  expect(await service.dispatch(owner,eventId)).toBe("rejected");expect(await service.dispatch(owner,eventId)).toBe("rejected");expect(calls).toHaveLength(2);
});
test("denies symlink store",()=>{symlinkSync(join(root,"missing"),join(root,"events.json"));expect(()=>new EventLedger(join(root,"events.json"))).toThrow();});
test("actual MCP HTTP wire initialize/catalog/subscribe/unsubscribe same auth boundary",async()=>{
  const token="fixture-token-"+ "a".repeat(32);
  const subject="static:"+createHash("sha256").update(token).digest("hex").slice(0,24);
  const config={...loadConfig({MCP_AUTH_TOKEN:token,MCP_ALLOWED_ROOTS:root,MCP_DEFAULT_CWD:root},root),host:"127.0.0.1",port:0,oauthEnabled:false};
  const services=createServices(config);const events=make(subject);
  const running=await startHttpServer(config,services,{buildTag:"events-test",createRequestServer:()=>createMcpServer(config,services,{registerAdditionalTools:server=>registerMcpEvents(server,events)})});
  const addr=running.httpServer.address() as AddressInfo;
  const post=async(method:string,params:unknown,auth=true)=>{
    const res=await fetch("http://127.0.0.1:"+addr.port+config.endpoint,{method:"POST",headers:{"Content-Type":"application/json","Accept":"application/json, text/event-stream",...(auth?{Authorization:"Bearer "+token}:{})},body:JSON.stringify({jsonrpc:"2.0",id:1,method,params})});
    return {status:res.status,body:await res.json() as any};
  };
  try{
    const init=await post("initialize",{protocolVersion:"2025-11-25",capabilities:{},clientInfo:{name:"test",version:"1"}});
    expect(init.body.result.capabilities.events).toEqual({});
    expect((await post("events/list",{},false)).status).toBe(401);
    expect((await post("events/list",{})).body.result.events[0].name).toBe(EVENT_NAME);
    const s=await post("events/subscribe",params());expect(s.body.result.id).toMatch(/^sub_/);
    expect((await post("events/unsubscribe",unParams())).body.result).toEqual({});
    const tools=await post("tools/list",{});expect(tools.body.result.tools.length).toBeGreaterThan(0);
  }finally{await running.close();}
});
