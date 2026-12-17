import http from 'node:http';

/** Private Unix sockets do not expose privileged control endpoints on app networks. */
export function privateRpc<T>(socketPath: string, endpoint: string, headers: Record<string,string>, payload: unknown): Promise<T> {
  return new Promise((resolve,reject) => {
    const body=JSON.stringify(payload);
    const request=http.request({socketPath,path:endpoint,method:'POST',headers:{...headers,'content-type':'application/json','content-length':Buffer.byteLength(body)}}, response => {
      const chunks:Buffer[]=[];let size=0;
      response.on('data',(chunk:Buffer)=> {size+=chunk.length;if(size>20*1024*1024){request.destroy(new Error('RPC response too large'));return;}chunks.push(chunk);});
      response.on('error',reject);
      response.on('end',()=>{try{const result=JSON.parse(Buffer.concat(chunks).toString());if(response.statusCode!==200)throw new Error(result.error||'Private RPC failed');resolve(result.result as T);}catch(error){reject(error);}});
    });
    request.setTimeout(30000,()=>request.destroy(new Error('Private RPC timed out')));
    request.on('error',reject);request.end(body);
  });
}
