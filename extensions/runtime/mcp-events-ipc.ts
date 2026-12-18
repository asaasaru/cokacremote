/** Opt-in narrow callback IPC. No generic proxy, credentials, or public port.
 * Only the existing egress owner may listen; gateway uses this private socket.
 */
import http from "node:http";
import { lstatSync, chmodSync, unlinkSync } from "node:fs";
import { dirname } from "node:path";
import * as z from "zod/v4";
import { createApprovedWebhookDelivery } from "./mcp-events-egress.js";
import { EVENT_NAME, validateCallback, type Delivery } from "./mcp-events.js";

export const EVENT_EGRESS_SOCKET="/run/mcp-events/service.sock";
const MAX_WIRE=16384;
const hash=z.string().regex(/^[a-f0-9]{64}$/);
const uuid=z.uuid();
const hosts=z.array(z.string().regex(/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/)).min(1).max(8);
export function callbackHosts(raw:unknown):ReadonlySet<string>{
  const parsed=hosts.parse(raw);
  if(new Set(parsed).size!==parsed.length)throw Error("duplicate callback host");
  return new Set(parsed);
}
const headersSchema=z.strictObject({
  "Content-Type":z.literal("application/json"),
  "webhook-id":z.string().regex(/^(?:[a-f0-9]{64}|verify_[a-f0-9]{32})$/),
  "webhook-timestamp":z.string().regex(/^\d{1,12}$/),
  "webhook-signature":z.string().regex(/^v1,[A-Za-z0-9+/]{43}=(?: v1,[A-Za-z0-9+/]{43}=)?$/),
  "X-MCP-Subscription-Id":z.string().regex(/^sub_[a-f0-9]{64}$/)
});
const verify=z.strictObject({type:z.literal("verification"),challenge:z.string().regex(/^[A-Za-z0-9_-]{32}$/)});
const event=z.strictObject({eventId:hash,name:z.literal(EVENT_NAME),timestamp:z.iso.datetime({offset:true}),
  data:z.strictObject({event_id:hash,request_id:uuid,queue_id:uuid}),cursor:z.null()});
const wire=z.strictObject({url:z.string().max(2048),body:z.string().max(MAX_WIRE),headers:headersSchema});
function decode(raw:unknown,allowed:ReadonlySet<string>){
  const item=wire.parse(raw);
  validateCallback(item.url,allowed);
  const body=Buffer.from(item.body,"base64");
  if(body.length>4096||body.toString("base64")!==item.body)throw Error("invalid webhook body");
  const payload=JSON.parse(body.toString("utf8"));
  const challenge=verify.safeParse(payload);
  if(challenge.success){
    if(!item.headers["webhook-id"].startsWith("verify_"))throw Error("wrong challenge id");
  }else{
    const e=event.parse(payload);
    if(e.eventId!==e.data.event_id||e.eventId!==item.headers["webhook-id"])throw Error("wrong event id");
  }
  return {url:item.url,body,headers:item.headers};
}
function privatePath(socketPath:string,expectSocket:boolean){
  const dir=lstatSync(dirname(socketPath));
  const uid=process.getuid?.();
  if(!dir.isDirectory()||dir.isSymbolicLink()||dir.uid!==uid||(dir.mode&0o077)!==0)throw Error("private event egress directory required");
  if(expectSocket){
    const s=lstatSync(socketPath);
    if(!s.isSocket()||s.uid!==uid||(s.mode&0o077)!==0)throw Error("private event egress socket required");
  }
}
const reply=z.strictObject({status:z.number().int().min(100).max(599),body:z.string().max(5500)});
export function createWebhookSocketDelivery(allowed:ReadonlySet<string>,socketPath=EVENT_EGRESS_SOCKET):Delivery{
  return async(url,body,headers)=>{
    const input={url,body:body.toString("base64"),headers};
    decode(input,allowed);
    privatePath(socketPath,true);
    const data=Buffer.from(JSON.stringify(input));
    if(data.length>MAX_WIRE)throw Error("webhook request too large");
    return new Promise((resolve,reject)=>{
      let timer:ReturnType<typeof setTimeout>|undefined;
      const req=http.request({socketPath,path:"/deliver",method:"POST",agent:false,
        headers:{"Content-Type":"application/json","Content-Length":String(data.length)}},res=>{
        if(res.statusCode!==200){res.resume();reject(Error("webhook worker denied"));return;}
        let size=0;const chunks:Buffer[]=[];
        res.on("data",(chunk:Buffer)=>{size+=chunk.length;if(size>8192){res.destroy(Error("webhook response too large"));return;}chunks.push(chunk);});
        res.on("error",reject);res.on("aborted",()=>reject(Error("webhook worker aborted")));
        res.on("end",()=>{try{
          const r=reply.parse(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          const b=Buffer.from(r.body,"base64");
          if(b.length>4096||b.toString("base64")!==r.body)throw Error("invalid worker response");
          resolve({status:r.status,body:b});
        }catch(e){reject(e);}});
      });
      timer=setTimeout(()=>req.destroy(Error("webhook worker timeout")),15000);
      timer.unref?.();
      req.on("error",reject);req.on("close",()=>clearTimeout(timer));
      req.end(data);
    });
  };
}
export async function startWebhookEgressSocket(allowed:ReadonlySet<string>,socketPath=EVENT_EGRESS_SOCKET,
  deliver:Delivery=createApprovedWebhookDelivery(allowed)){
  privatePath(socketPath,false);
  // Never unlink an unknown or possibly live listener. Operator reconciles a
  // stale socket in the private volume before opt-in startup.
  try{lstatSync(socketPath);throw Error("event egress socket already exists");}
  catch(e){if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;}
  const server=http.createServer((req,res)=>{
    const length=Number(req.headers["content-length"]);
    if(req.method!=="POST"||req.url!=="/deliver"||req.headers["content-type"]!=="application/json"||
      !Number.isSafeInteger(length)||length<1||length>MAX_WIRE){res.writeHead(400).end();return;}
    let size=0;const chunks:Buffer[]=[];
    req.on("data",(chunk:Buffer)=>{size+=chunk.length;if(size>length||size>MAX_WIRE){req.destroy();return;}chunks.push(chunk);});
    req.on("end",()=>{void(async()=>{
      try{
        if(size!==length)throw Error("invalid request length");
        const input=decode(JSON.parse(Buffer.concat(chunks).toString("utf8")),allowed);
        const result=await deliver(input.url,input.body,input.headers);
        if(!Buffer.isBuffer(result.body)||result.body.length>4096||!Number.isInteger(result.status)||result.status<100||result.status>599)throw Error("invalid delivery response");
        res.writeHead(200,{"Content-Type":"application/json"}).end(JSON.stringify({status:result.status,body:result.body.toString("base64")}));
      }catch{if(!res.headersSent)res.writeHead(403).end();}
    })();});
    req.on("error",()=>res.destroy());
  });
  server.on("upgrade",(_req,s)=>s.destroy());
  server.on("connect",(_req,s)=>s.destroy());
  server.maxConnections=16;server.headersTimeout=5000;server.requestTimeout=15000;
  server.setTimeout(20000,s=>s.destroy());
  const old=process.umask(0o077);
  try{await new Promise<void>((resolve,reject)=>{server.once("error",reject);server.listen(socketPath,resolve);});chmodSync(socketPath,0o600);}
  catch(e){server.close();throw e;}
  finally{process.umask(old);}
  const identity=lstatSync(socketPath);
  return {server,close:async()=>{
    await new Promise<void>(resolve=>server.close(()=>resolve()));
    try{const s=lstatSync(socketPath);if(s.isSocket()&&s.ino===identity.ino&&s.dev===identity.dev)unlinkSync(socketPath);}catch(e){if((e as NodeJS.ErrnoException).code!=="ENOENT")throw e;}
  }};
}
