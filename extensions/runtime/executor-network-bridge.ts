import http from 'node:http';
import net from 'node:net';
import { lstat, unlink } from 'node:fs/promises';

/** Executor has network_mode:none. These are its only external data channels. */
export async function startExecutorNetworkBridges(options: {egressSocket?:string; appSocket?:string; proxyPort?:number}={}) {
  const egressSocket=options.egressSocket??'/run/egress/service.sock';
  const appSocket=options.appSocket??'/run/preview-app/service.sock';
  const proxy=net.createServer(client=>{
    const upstream=net.connect(egressSocket);
    client.setTimeout(30000,()=>client.destroy());upstream.setTimeout(30000,()=>upstream.destroy());
    client.on('error',()=>upstream.destroy());upstream.on('error',()=>client.destroy());
    client.on('close',()=>upstream.destroy());upstream.on('close',()=>client.destroy());
    client.pipe(upstream).pipe(client);
  });
  proxy.maxConnections=256;
  function target(req:http.IncomingMessage) {
    const value=req.headers['x-preview-port'];
    if(typeof value!=='string'||!/^4\d{3}$/.test(value))return;
    const headers={...req.headers};delete headers['x-preview-port'];
    return {hostname:'127.0.0.1',port:Number(value),method:req.method,path:req.url,headers};
  }
  const apps=http.createServer((req,res)=>{
    const destination=target(req);if(!destination){res.writeHead(403).end();return;}
    const upstream=http.request(destination,response=>{res.writeHead(response.statusCode??502,response.headers);response.pipe(res);});
    upstream.setTimeout(30000,()=>upstream.destroy());
    res.on('close',()=>upstream.destroy());upstream.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end();});
    req.pipe(upstream);
  });
  apps.on('upgrade',(req,client,head)=>{
    client.on('error',()=>client.destroy());
    const destination=target(req);if(!destination||req.headers.upgrade?.toLowerCase()!=='websocket'){client.destroy();return;}
    const upstream=http.request(destination);
    client.on('close',()=>upstream.destroy());upstream.on('error',()=>client.destroy());
    upstream.on('response',()=>client.destroy());
    upstream.on('upgrade',(response,peer,upstreamHead)=>{
      client.write(`HTTP/1.1 101 Switching Protocols\r\n${Object.entries(response.headers).map(([k,v])=>`${k}: ${v}`).join('\r\n')}\r\n\r\n`);
      if(head.length)peer.write(head);if(upstreamHead.length)client.write(upstreamHead);
      peer.on('error',()=>client.destroy());peer.on('close',()=>client.destroy());
      client.on('close',()=>peer.destroy());client.pipe(peer).pipe(client);
    });upstream.end();
  });
  apps.maxConnections=256;apps.headersTimeout=10000;apps.requestTimeout=30000;
  try {const entry=await lstat(appSocket);if(!entry.isSocket())throw Error('Unexpected app socket path');await unlink(appSocket);}
  catch(error){if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;}
  const old=process.umask(0o077);
  try {
    await new Promise<void>((resolve,reject)=>{apps.once('error',reject);apps.listen(appSocket,resolve);});
    await new Promise<void>((resolve,reject)=>{proxy.once('error',reject);proxy.listen(options.proxyPort??3128,'127.0.0.1',resolve);});
  }catch(error){apps.close();proxy.close();throw error;}finally{process.umask(old);}
  return {apps,proxy,close:()=>{apps.close();proxy.close();}};
}
