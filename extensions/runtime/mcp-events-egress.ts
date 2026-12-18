/** Bounded, pinned HTTPS delivery for the existing approved egress owner.
 * DO NOT instantiate this in the auth gateway to bypass its network boundary.
 * Deployment requires a registered narrow internal transport; no listener here.
 */
import https from "node:https";
import type { IncomingMessage } from "node:http";
import { pinnedCallback, type Delivery } from "./mcp-events.js";

export function createApprovedWebhookDelivery(
  allowedHosts:ReadonlySet<string>,
  options:{resolve?:(hostname:string)=>Promise<string[]>;request?:typeof https.request}={}
):Delivery {
  if(!allowedHosts.size)throw new Error("callback host enrollment missing");
  const request=options.request??https.request;
  return async(raw,body,headers)=>{
    if(!Buffer.isBuffer(body)||body.length>262144)throw new Error("payload_limit");
    const target=await pinnedCallback(raw,allowedHosts,options.resolve);
    const headerKeys=["Content-Type","webhook-id","webhook-timestamp","webhook-signature","X-MCP-Subscription-Id"];
    if(Object.keys(headers).length!==headerKeys.length||headerKeys.some(k=>typeof headers[k]!=="string"||!headers[k]||headers[k]!.length>512||/[\r\n]/.test(headers[k]!)))throw new Error("invalid_headers");
    return new Promise((resolve,reject)=>{
      let done=false;
      let req:ReturnType<typeof https.request>|undefined;
      const finish=(error?:Error,result?:{status:number;body:Buffer})=>{
        if(done)return;done=true;clearTimeout(timer);
        if(error){req?.destroy();reject(error);}else if(result){resolve(result);}
      };
      const timer=setTimeout(()=>finish(new Error("webhook_timeout")),10000);
      timer.unref?.();
      const onResponse=(res:IncomingMessage)=>{
        const status=res.statusCode??0;
        if(status<100||status>599){res.destroy();finish(new Error("invalid_response"));return;}
        // No redirect following; caller classifies outcome. Read at most 4 KiB.
        const chunks:Buffer[]=[];let size=0;
        res.on("data",(chunk:Buffer|string)=>{
          const b=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=b.length;
          if(size>4096){res.destroy();finish(new Error("response_limit"));return;}
          chunks.push(b);
        });
        res.on("aborted",()=>finish(new Error("webhook_aborted")));
        res.on("error",()=>finish(new Error("webhook_response_error")));
        res.on("end",()=>finish(undefined,{status,body:Buffer.concat(chunks)}));
      };
      try{
        // Numeric address is the previously validated DNS result, so there is
        // no second DNS resolution. Preserve TLS SNI/name and HTTP Host.
        req=request({hostname:target.address,port:443,path:target.path,method:"POST",servername:target.servername,
          rejectUnauthorized:true,agent:false,headers:{...headers,Host:target.host,"Content-Length":String(body.length)}},onResponse);
        req.on("error",()=>finish(new Error("webhook_transport_error")));
        req.end(body);
      }catch{finish(new Error("webhook_transport_error"));}
    });
  };
}
