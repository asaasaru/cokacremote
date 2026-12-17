import { mkdtemp, rm, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { describe, beforeEach, afterEach, it, expect, vi } from "vitest";
import { ReceiptStore } from "../src/receipt-store.js";
import { ReceiptCoordinator, type TrustedExecutionAdapter, type ExecutionObservation } from "../src/receipt-coordinator.js";
import { ProcessManager } from "../src/process-manager.js";
import type { RequestIdentity } from "../src/receipt-state.js";

const identity: RequestIdentity = {requestId:"fixture-1", digest:"a".repeat(64), subject:"fixture-client",device:"fixture-device"};
let root:string, db:string, store:ReceiptStore;
let manager:ProcessManager;
beforeEach(async()=>{
  root=await mkdtemp(path.join(os.tmpdir(),"coka-coordinator-"));
  db=path.join(root,"observations.sqlite");
  store=new ReceiptStore(db);
  manager=new ProcessManager({maxRetainedOutputBytes:1024*1024,processRetentionMs:60000,maxProcesses:4,defaultMaxOutputBytes:1024*1024});
});
afterEach(async()=>{await manager.shutdown();store.close();await rm(root,{recursive:true,force:true})});
function fixtureAdapter():TrustedExecutionAdapter {
  return {
    authorize: async (r)=>{if(r.subject!==identity.subject||r.device!==identity.device||r.digest!==identity.digest||r.requestId!==identity.requestId) throw Error("fixture authorization rejected")},
    execute: async (r)=>{
      // Only fixed synthetic child with a disposable marker. No caller command or path.
      const id=manager.start({executable:process.execPath,args:["-e","require('node:fs').appendFileSync('marker','one\\n')"],cwd:root,commandForDisplay:"fixed test marker",timeoutMs:5000});
      await manager.waitForExit(id,6000);
      const result=await manager.read(id);
      return {...r,state:result.running?"uncertain":result.exitCode===0?"succeeded":"failed"};
    },
    observe:async()=>undefined,
  };
}
describe("durable execution coordination using a fixed native fixture",()=>{
  it("runs one actual native child on concurrent and repeated submissions",async()=>{
    const adapter=fixtureAdapter();const execute=vi.spyOn(adapter,"execute");
    const other=new ReceiptStore(db);
    try{
      const c=new ReceiptCoordinator(store,adapter),d=new ReceiptCoordinator(other,adapter);
      await Promise.all([c.submit(identity),d.submit(identity)]);
      expect((await c.status(identity))?.state).toBe("succeeded");
      expect((await d.submit(identity)).state).toBe("succeeded");
      expect(execute).toHaveBeenCalledTimes(1);
      expect(await readFile(path.join(root,"marker"),"utf8")).toBe("one\n");
    }finally{other.close()}
  });
  it("reuses completed state after reopening and never dispatches again",async()=>{
    const adapter=fixtureAdapter();const execute=vi.spyOn(adapter,"execute");
    expect((await new ReceiptCoordinator(store,adapter).submit(identity)).state).toBe("succeeded");
    store.close();store=new ReceiptStore(db);
    expect((await new ReceiptCoordinator(store,adapter).submit(identity)).state).toBe("succeeded");
    expect(execute).toHaveBeenCalledTimes(1);
  });
  it("does not re-run when transport loses a result after a side effect",async()=>{
    const adapter=fixtureAdapter();const real=adapter.execute.bind(adapter);
    adapter.execute=vi.fn(async r=>{await real(r);throw Error("simulated disconnect")});
    const c=new ReceiptCoordinator(store,adapter);
    expect((await c.submit(identity)).state).toBe("uncertain");
    store.close();store=new ReceiptStore(db);
    const reopened=new ReceiptCoordinator(store,adapter);
    expect((await reopened.submit(identity)).state).toBe("uncertain");
    adapter.observe=vi.fn(async r=> (await readFile(path.join(root,"marker"),"utf8"))==="one\n" ? {...r,state:"succeeded" as const} : undefined);
    expect((await reopened.reconcile(identity))?.state).toBe("succeeded");
    expect(adapter.execute).toHaveBeenCalledTimes(1);
    expect(await readFile(path.join(root,"marker"),"utf8")).toBe("one\n");
  });
  it("never dispatches a pre-existing accepted or running receipt after restart",async()=>{
    const adapter=fixtureAdapter();const execute=vi.spyOn(adapter,"execute");
    store.recordAccepted(identity);store.close();store=new ReceiptStore(db);
    const c=new ReceiptCoordinator(store,adapter);
    expect((await c.submit(identity)).state).toBe("accepted");
    expect((await c.reconcile(identity))?.state).toBe("uncertain");
    expect(execute).not.toHaveBeenCalled();
  });
  it("rejects unverified subject before dispatch or status disclosure",async()=>{
    const adapter=fixtureAdapter(),c=new ReceiptCoordinator(store,adapter);
    const execute=vi.spyOn(adapter,"execute");
    const wrong={...identity,subject:"other"};
    await expect(c.submit(wrong)).rejects.toThrow("authorization rejected");
    await expect(c.status(wrong)).rejects.toThrow("authorization rejected");
    expect(store.read(identity)).toBeUndefined();expect(execute).not.toHaveBeenCalled();
  });
  it("does not adopt a mismatched returned observation",async()=>{
    const adapter=fixtureAdapter();adapter.execute=vi.fn(async r=>({...r,device:"other",state:"succeeded" as const}));
    expect((await new ReceiptCoordinator(store,adapter).submit(identity)).state).toBe("uncertain");
  });
  it("preserves verified failure and does not retry",async()=>{
    const adapter=fixtureAdapter();adapter.execute=vi.fn(async r=>({...r,state:"failed" as const}));
    const c=new ReceiptCoordinator(store,adapter);
    expect((await c.submit(identity)).state).toBe("failed");
    expect((await c.submit(identity)).state).toBe("failed");
    expect(adapter.execute).toHaveBeenCalledTimes(1);
  });
  it("does not lose a verified completion when an observer races dispatch",async()=>{
    const adapter=fixtureAdapter();const real=adapter.execute.bind(adapter);
    let signalStarted!:()=>void;
    const started=new Promise<void>(resolve=>{signalStarted=resolve});
    let release!:()=>void;
    const pause=new Promise<void>(resolve=>{release=resolve});
    adapter.execute=vi.fn(async r=>{signalStarted();await pause;return real(r)});
    const c=new ReceiptCoordinator(store,adapter);
    const pending=c.submit(identity);
    await started;
    try {
      expect((await c.reconcile(identity))?.state).toBe("uncertain");
      expect((await c.submit(identity)).state).toBe("uncertain");
    } finally { release(); }
    expect((await pending).state).toBe("succeeded");
    expect(adapter.execute).toHaveBeenCalledTimes(1);
  });
  it("does not dispatch or synthesize a receipt when an unknown request is queried",async()=>{
    const adapter=fixtureAdapter();const execute=vi.spyOn(adapter,"execute");
    const c=new ReceiptCoordinator(store,adapter);
    expect(await c.reconcile(identity)).toBeUndefined();
    expect(await c.status(identity)).toBeUndefined();expect(execute).not.toHaveBeenCalled();
  });
});
