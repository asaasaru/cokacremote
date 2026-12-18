/** RFM2612092319. Authenticated MCP Events extension, disabled unless an
 * operator supplies the existing authorized Buzz admission + egress adapter.
 * Never treat HTTP success as model ACK. Do not use with an unverified source.
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import { lstatSync, fstatSync, openSync, closeSync, readFileSync, writeFileSync, renameSync, unlinkSync, fsyncSync, constants } from "node:fs";
import { dirname } from "node:path";
import { isIP } from "node:net";
import { resolvePublicTarget } from "./egress-proxy.js";
import * as z from "zod/v4";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { authenticatedSubject } from "../../src/auth.js";
export const EVENT_NAME = "buzz.message.created";
const hex = /^[a-f0-9]{64}$/;
const id = /^[A-Za-z0-9_.:-]{1,128}$/;
const MAX_BODY = 262144, MAX_FILE = 4*1024*1024, MAX_SUBS=128, MAX_EVENTS=4096;
const TTL=24*60*60*1000;
export type Delivery = (url:string, body:Buffer, headers:Record<string,string>)=>Promise<{status:number;body:Buffer}>;
export type Authorized = (owner:string,queue:string)=>Promise<boolean>|boolean;
export type VerifiedAdmission = {owner:string;queue:string;eventId:string;requestId:string;kind:string;occurredAt:string};
type Sub={id:string;owner:string;queue:string;url:string;secret:string;previous?:string;rotationUntil?:number;expires:number};
type State="accepted"|"dispatching"|"delivered"|"uncertain"|"rejected"|"acked"|"result"|"fallback_committed";
type EventRow=VerifiedAdmission & {state:State;subId?:string;status?:number;ackEventId?:string;resultEventId?:string;acceptedAt:number;deliveredAt?:number;ackedAt?:number;resultAt?:number};
type Ledger={version:1;subs:Sub[];events:EventRow[]};
export class EventError extends Error {
  constructor(readonly code:number,readonly reason:string){super(reason);}
}
function must(ok:unknown,reason="invalid_params"):asserts ok {if(!ok)throw new EventError(-32602,reason);}
const hash=(s:string)=>createHash("sha256").update(s).digest("hex");
const safeId=(v:unknown):v is string=>typeof v==="string"&&id.test(v);
function key(secret:string):Buffer {
  must(typeof secret==="string"&&/^whsec_[A-Za-z0-9+/]+={0,2}$/.test(secret),"invalid_secret");
  const b=Buffer.from(secret.slice(6),"base64");
  must(b.length>=24&&b.length<=64&&b.toString("base64")===secret.slice(6),"invalid_secret");
  return b;
}
function callbackSyntax(raw:string):URL {
  must(typeof raw==="string"&&raw.length<=2048&&!/[\s\\]/.test(raw),"invalid_callback");
  let u:URL;try{u=new URL(raw);}catch{throw new EventError(-32602,"invalid_callback");}
  must(u.protocol==="https:"&&!u.username&&!u.password&&!u.hash&&!u.search&&(!u.port||u.port==="443")&&
       isIP(u.hostname)===0,"callback_not_allowed");
  return u;
}
export function validateCallback(raw:string,allowed:ReadonlySet<string>):URL {
  const u=callbackSyntax(raw);
  must(allowed.has(u.hostname),"callback_not_allowed");
  return u;
}
/** Same existing public-IPv4 DNS validator. Return the pinned connection
 * parameters to an operator-approved HTTPS adapter; no direct network here.
 * The adapter must set TLS servername, Host, reject redirects and cap response.
 */
export async function pinnedCallback(raw:string,allowed:ReadonlySet<string>,resolve?:(name:string)=>Promise<string[]>){
  const u=validateCallback(raw,allowed);
  const target=await resolvePublicTarget(u.href,resolve);
  return {address:target.address,port:443 as const,hostname:u.hostname,path:u.pathname,servername:u.hostname,host:u.host};
}
export function sign(idValue:string,sub:Sub,body:Buffer,now:number):Record<string,string>{
  must(safeId(idValue)&&body.byteLength<=MAX_BODY);
  const timestamp=String(Math.floor(now/1000));
  const message=Buffer.concat([Buffer.from(idValue+"."+timestamp+"."),body]);
  const secrets=[sub.secret,...(sub.previous&&sub.rotationUntil&&now<sub.rotationUntil?[sub.previous]:[])];
  const signature=secrets.map(s=>"v1,"+createHmac("sha256",key(s)).update(message).digest("base64")).join(" ");
  return {"Content-Type":"application/json","webhook-id":idValue,"webhook-timestamp":timestamp,"webhook-signature":signature,"X-MCP-Subscription-Id":sub.id};
}
const subParams=z.strictObject({name:z.literal(EVENT_NAME),arguments:z.strictObject({queue_id:z.string().regex(id)}),
 delivery:z.strictObject({mode:z.literal("webhook"),url:z.string().max(2048),secret:z.string().max(128)}),
 cursor:z.null().optional(),ttlMs:z.number().int().positive().nullable().optional()});
const unsubParams=z.strictObject({name:z.literal(EVENT_NAME),arguments:z.strictObject({queue_id:z.string().regex(id)}),
 delivery:z.strictObject({mode:z.literal("webhook"),url:z.string().max(2048)})});
const subscriptionRow=z.strictObject({id:z.string().regex(/^sub_[a-f0-9]{64}$/),owner:z.string().max(256),queue:z.string().regex(id),url:z.string().max(2048),secret:z.string().max(128),previous:z.string().max(128).optional(),rotationUntil:z.number().optional(),expires:z.number()});
const eventRow=z.strictObject({owner:z.string().max(256),queue:z.string().regex(id),eventId:z.string().regex(hex),requestId:z.string().regex(id),kind:z.literal("REQUEST"),occurredAt:z.iso.datetime({offset:true}),state:z.enum(["accepted","dispatching","delivered","uncertain","rejected","acked","result","fallback_committed"]),subId:z.string().optional(),status:z.number().optional(),ackEventId:z.string().regex(hex).optional(),resultEventId:z.string().regex(hex).optional(),acceptedAt:z.number(),deliveredAt:z.number().optional(),ackedAt:z.number().optional(),resultAt:z.number().optional()});
const ledgerSchema=z.strictObject({version:z.literal(1),subs:z.array(subscriptionRow).max(MAX_SUBS),events:z.array(eventRow).max(MAX_EVENTS)});
export class EventLedger {
  private state:Ledger;
  constructor(private readonly path:string){
    // Existing OAuth volume only; caller supplies path, never the MCP request.
    const parent=lstatSync(dirname(path));must(parent.isDirectory()&&!parent.isSymbolicLink(),"invalid_store");
    let fd:number;
    try{fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);}
    catch(error){
      if((error as NodeJS.ErrnoException).code!=="ENOENT")throw error;
      // A dangling symlink must not be mistaken for a missing store.
      try{lstatSync(path);throw new EventError(-32602,"invalid_store");}
      catch(e){if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;}
      this.state={version:1,subs:[],events:[]};return;
    }
    try{
      const stat=fstatSync(fd);
      must(stat.isFile()&&!stat.isSymbolicLink()&&(stat.mode&0o077)===0&&stat.size<=MAX_FILE,"invalid_store");
      this.state=ledgerSchema.parse(JSON.parse(readFileSync(fd,"utf8")));
    }finally{closeSync(fd);}
  }
  read():Ledger{return structuredClone(this.state);}
  update<T>(fn:(s:Ledger)=>T):T{
    const next=this.read(), result=fn(next);
    ledgerSchema.parse(next);
    const data=JSON.stringify(next);
    must(Buffer.byteLength(data)<=MAX_FILE,"store_full");
    const tmp=this.path+"."+randomBytes(12).toString("hex")+".tmp";
    let fd:number|undefined;
    try{
      fd=openSync(tmp,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
      writeFileSync(fd,data);fsyncSync(fd);closeSync(fd);fd=undefined;
      renameSync(tmp,this.path);this.state=next;
    }catch(e){if(fd!==undefined)closeSync(fd);try{unlinkSync(tmp);}catch{}throw e;}
    return result;
  }
}
export class McpEvents {
  // Bound by the existing subscription ceiling. Cache exact callback identity,
  // including the signing-key digest, never reuse verification across owners.
  private readonly callbackProofs=new Map<string,{digest:string;until:number}>();
  private readonly pendingVerification=new Map<string,symbol>();
  constructor(private readonly options:{
    store:EventLedger; allowedHosts:ReadonlySet<string>; authorize:Authorized; discover:(owner:string)=>Promise<boolean>|boolean;
    admitted:(event:VerifiedAdmission)=>Promise<boolean>|boolean;
    verifyReply:(event:VerifiedAdmission,replyEventId:string,kind:"ACK"|"RESULT")=>Promise<boolean>|boolean;
    deliver:Delivery; now?:()=>number; discoveryOnly?:(hostname:string)=>void;
  }){}
  private now(){return this.options.now?.()??Date.now();}
  private async access(owner:string,queue:string){
    if(!owner||owner.length>256||!safeId(queue)||!(await this.options.authorize(owner,queue)))throw new EventError(-32001,"not_authorized");
  }
  async list(owner:string){
    if(!(await this.options.discover(owner)))return {events:[]};
    return {events:[{name:EVENT_NAME,description:"Verified new task in your authorized Buzz inbox",delivery:["webhook"],
      inputSchema:{type:"object",properties:{queue_id:{type:"string"}},required:["queue_id"],additionalProperties:false},
      payloadSchema:{type:"object",properties:{event_id:{type:"string"},request_id:{type:"string"},queue_id:{type:"string"}},required:["event_id","request_id","queue_id"],additionalProperties:false}}]};
  }
  private subId(owner:string,queue:string,url:string){return "sub_"+hash(JSON.stringify([owner,EVENT_NAME,queue,url]));}
  async subscribe(owner:string,raw:unknown){
    const p=subParams.safeParse(raw);must(p.success);
    const {arguments:a,delivery:d,ttlMs}=p.data;
    await this.access(owner,a.queue_id);key(d.secret);
    if(this.options.discoveryOnly){
      const u=callbackSyntax(d.url);
      // Hostname is an untrusted enrollment candidate, never permission.
      must(/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(u.hostname),"invalid_callback");
      this.options.discoveryOnly(u.hostname);
      throw new EventError(-32015,"callback_enrollment_required");
    }
    const url=validateCallback(d.url,this.options.allowedHosts).href, sid=this.subId(owner,a.queue_id,url);
    const now=this.now(), expiry=now+Math.min(ttlMs??TTL,TTL);
    // Work and Dots are alternative receivers, not simultaneous wake lanes.
    // Keep the existing subscription on conflict; never auto-switch identities.
    const conflicts=(rows:Sub[],at:number)=>rows.some(x=>x.owner===owner&&x.queue===a.queue_id&&x.expires>at&&x.id!==sid);
    must(!conflicts(this.options.store.read().subs,now),"wake_subscription_conflict");
    const previous=this.options.store.read().subs.find(s=>s.id===sid&&s.expires>now);
    const s:Sub={id:sid,owner,queue:a.queue_id,url,secret:d.secret,expires:expiry,
      ...(previous&&previous.secret!==d.secret?{previous:previous.secret,rotationUntil:Math.min(now+60000,expiry)}:
        previous?.previous&&previous.rotationUntil&&previous.rotationUntil>now?{previous:previous.previous,rotationUntil:previous.rotationUntil}:{})};
    const proofDigest=hash(d.secret);
    const proof=this.callbackProofs.get(sid);
    // A separate refresh cannot resurrect a subscription after an unsubscribe.
    must(!this.pendingVerification.has(sid)&&this.pendingVerification.size<MAX_SUBS,"subscription_busy");
    const operation=Symbol();
    this.pendingVerification.set(sid,operation);
    try {
    // Recheck before callback; only recent proof for the exact same secret is reusable.
    if(!proof||proof.digest!==proofDigest||proof.until<=this.now()){
    const challenge=randomBytes(24).toString("base64url");
    const body=Buffer.from(JSON.stringify({type:"verification",challenge}));
    let ok=false;
    try{
      const response=await this.options.deliver(url,body,sign("verify_"+randomBytes(16).toString("hex"),s,body,now));
      if(response.status>=200&&response.status<300&&response.body.length<=4096){
        const v=JSON.parse(response.body.toString("utf8"))?.challenge;
        ok=typeof v==="string"&&Buffer.byteLength(v)===Buffer.byteLength(challenge)&&timingSafeEqual(Buffer.from(v),Buffer.from(challenge));
      }
    }catch{}
    if(!ok)throw new EventError(-32015,"challenge_failed");
    }
    await this.access(owner,a.queue_id);
    must(this.pendingVerification.get(sid)===operation,"subscription_cancelled");
    must(expiry>this.now(),"subscription_expired");
    this.options.store.update(l=>{
      const at=this.now();
      // Recheck after the asynchronous callback verification: a concurrent
      // subscription for another endpoint may have won in the meantime.
      must(!conflicts(l.subs,at),"wake_subscription_conflict");
      l.subs=l.subs.filter(x=>x.expires>at&&x.id!==sid);
      must(l.subs.length<MAX_SUBS&&l.subs.filter(x=>x.owner===owner).length<8,"subscription_limit");
      l.subs.push(s);
    });
    // Reusing a proof never extends its original verification lifetime.
    if(!proof||proof.digest!==proofDigest||proof.until<=now){
      for(const [k,v] of this.callbackProofs)if(v.until<=this.now())this.callbackProofs.delete(k);
      if(this.callbackProofs.size<MAX_SUBS||this.callbackProofs.has(sid))
        this.callbackProofs.set(sid,{digest:proofDigest,until:Math.min(now+300000,expiry)});
    }
    return {id:sid,refreshBefore:new Date(expiry).toISOString(),cursor:null,truncated:false};
    }finally{
      if(this.pendingVerification.get(sid)===operation)this.pendingVerification.delete(sid);
    }
  }
  async unsubscribe(owner:string,raw:unknown){
    const p=unsubParams.safeParse(raw);must(p.success);
    await this.access(owner,p.data.arguments.queue_id);
    const url=validateCallback(p.data.delivery.url,this.options.allowedHosts).href;
    const sid=this.subId(owner,p.data.arguments.queue_id,url);
    this.pendingVerification.delete(sid);
    this.callbackProofs.delete(sid);
    this.options.store.update(l=>{l.subs=l.subs.filter(s=>s.id!==sid||s.owner!==owner);});
    return {};
  }
  hasOriginal(owner:string,eventId:string):boolean {
    return this.options.store.read().events.some(x=>x.owner===owner&&x.eventId===eventId);
  }
  private row(owner:string,eventId:string){
    const r=this.options.store.read().events.find(x=>x.owner===owner&&x.eventId===eventId);
    if(!r)throw new EventError(-32001,"not_found");return r;
  }
  /** Invoked ONLY by existing signed Buzz admission, never a public MCP tool. */
  async accept(e:VerifiedAdmission){
    await this.access(e.owner,e.queue);
    if(e.kind!=="REQUEST")return "ignored";
    must(hex.test(e.eventId)&&safeId(e.requestId)&&z.iso.datetime({offset:true}).safeParse(e.occurredAt).success);
    if(!(await this.options.admitted(e)))throw new EventError(-32001,"unverified_admission");
    return this.options.store.update(l=>{
      const old=l.events.find(x=>x.owner===e.owner&&(x.eventId===e.eventId||x.requestId===e.requestId));
      if(old){must(old.eventId===e.eventId&&old.requestId===e.requestId&&old.queue===e.queue,"event_conflict");return old.state;}
      must(l.events.length<MAX_EVENTS,"event_limit");l.events.push({...e,state:"accepted",acceptedAt:this.now()});return "accepted";
    });
  }
  async dispatch(owner:string,eventId:string){
    const e=this.row(owner,eventId);
    await this.access(owner,e.queue);
    if(e.state!=="accepted")return e.state;
    const now=this.now(), subs=this.options.store.read().subs.filter(s=>s.owner===owner&&s.queue===e.queue&&s.expires>now);
    if(subs.length===0)return "no_unique_subscription";
    // Existing ambiguous registrations must not trigger a second wake route.
    if(subs.length>1)return "wake_subscription_conflict";
    const s=subs[0]!;
    validateCallback(s.url,this.options.allowedHosts);
    const claimed=this.options.store.update(l=>{
      const r=l.events.find(x=>x.owner===owner&&x.eventId===eventId)!;
      const still=l.subs.find(x=>x.id===s.id&&x.secret===s.secret&&x.expires>this.now());
      if(r.state!=="accepted"||!still)return false;
      r.state="dispatching";r.subId=s.id;return true;
    });
    if(!claimed)return this.row(owner,eventId).state;
    let status:number|undefined,state:State="uncertain";
    try{
      await this.access(owner,e.queue);
      if(!(await this.options.admitted(e)))throw new Error("admission revoked");
      await this.access(owner,e.queue);
      // The awaited access/admission checks can race with unsubscribe, rotation
      // or expiration. Re-read immediately before transport; never resurrect.
      const active=this.options.store.read().subs.find(x=>x.id===s.id&&x.owner===owner&&x.queue===e.queue&&x.url===s.url&&x.secret===s.secret&&x.expires>this.now());
      if(!active)throw new Error("subscription no longer active");
      const body=Buffer.from(JSON.stringify({eventId:e.eventId,name:EVENT_NAME,timestamp:e.occurredAt,data:{event_id:e.eventId,request_id:e.requestId,queue_id:e.queue},cursor:null}));
      status=(await this.options.deliver(s.url,body,sign(e.eventId,active,body,this.now()))).status;
      if(status>=200&&status<300)state="delivered";else if(status===410||status===413)state="rejected";
    }catch{}
    this.options.store.update(l=>{
      const r=l.events.find(x=>x.owner===owner&&x.eventId===eventId)!;
      if(status!==undefined)r.status=status;
      if(state==="delivered")r.deliveredAt=this.now();
      if(r.state==="dispatching")r.state=state;
    });
    return this.row(owner,eventId).state;
  }
  /** Requires existing verified original-event reply, not just caller-supplied
   * success text. Can reconcile out-of-order ACK after ambiguous transport.
   */
  async observeReply(owner:string,eventId:string,replyEventId:string,kind:"ACK"|"RESULT"){
    const e=this.row(owner,eventId);await this.access(owner,e.queue);
    must(hex.test(replyEventId)&&replyEventId!==eventId&&["dispatching","uncertain","delivered","acked","result","fallback_committed"].includes(e.state));
    if(!(await this.options.verifyReply(e,replyEventId,kind)))throw new EventError(-32001,"unverified_reply");
    return this.options.store.update(l=>{
      const r=l.events.find(x=>x.owner===owner&&x.eventId===eventId)!;
      must(!l.events.some(x=>x.owner===owner&&x.eventId!==eventId&&(x.ackEventId===replyEventId||x.resultEventId===replyEventId)),"reply_conflict");
      if(kind==="ACK"){must(!r.ackEventId||r.ackEventId===replyEventId,"ack_conflict");r.ackEventId=replyEventId;r.ackedAt??=this.now();if(r.state!=="result")r.state="acked";}
      else{must(!r.resultEventId||r.resultEventId===replyEventId,"result_conflict");r.resultEventId=replyEventId;r.resultAt??=this.now();r.state="result";}
      return r.state;
    });
  }
  async status(owner:string,eventId:string){const r=this.row(owner,eventId);await this.access(owner,r.queue);return {state:r.state,acceptedAt:r.acceptedAt,deliveredAt:r.deliveredAt,ackedAt:r.ackedAt,resultAt:r.resultAt};}
  /** Advisory only. Existing shared admission must atomically claim any fallback. */
  /** A single durable reservation for an enrolled host consumer. A lost response is not permission to replay. */
  async reserveFallback(owner:string,eventId:string){
    const e=this.row(owner,eventId);await this.access(owner,e.queue);
    if(!(await this.options.admitted(e)))return false;
    await this.access(owner,e.queue);
    return this.options.store.update(l=>{
      const r=l.events.find(x=>x.owner===owner&&x.eventId===eventId)!;
      if(r.state!=="accepted"||l.subs.some(x=>x.owner===owner&&x.queue===r.queue&&x.expires>this.now()))return false;
      r.state="fallback_committed";return true;
    });
  }
  async mayFallback(owner:string,eventId:string){const r=this.row(owner,eventId);await this.access(owner,r.queue);return r.state==="accepted";}
}
const ListRequest=z.object({method:z.literal("events/list"),params:z.object({cursor:z.string().optional()}).optional()});
const SubscribeRequest=z.object({method:z.literal("events/subscribe"),params:z.unknown()});
const UnsubscribeRequest=z.object({method:z.literal("events/unsubscribe"),params:z.unknown()});
/** Same MCP authenticated transport. No new HTTP endpoint or unauthenticated route. */
export function registerMcpEvents(server:McpServer,service:McpEvents){
  // SDK 1.32.1's capability schema predates events. Server serializes its
  // own capabilities on initialize; verify actual wire response in tests.
  server.server.registerCapabilities({events:{}} as Parameters<typeof server.server.registerCapabilities>[0]);
  const invoke=async(extra:Parameters<typeof authenticatedSubject>[0],fn:(owner:string)=>Promise<Record<string,unknown>>)=>{
    try{return await fn(authenticatedSubject(extra));}
    catch(e){
      const {McpError}=await import("@modelcontextprotocol/sdk/types.js");
      throw e instanceof EventError?new McpError(e.code,e.reason,{reason:e.reason}):new McpError(-32603,"event operation failed");
    }
  };
  server.server.setRequestHandler(ListRequest,(request,extra)=>invoke(extra,async owner=>{must(!request.params?.cursor,"invalid_cursor");return service.list(owner);}));
  server.server.setRequestHandler(SubscribeRequest,(request,extra)=>invoke(extra,owner=>service.subscribe(owner,request.params)));
  server.server.setRequestHandler(UnsubscribeRequest,(request,extra)=>invoke(extra,owner=>service.unsubscribe(owner,request.params)));
}
