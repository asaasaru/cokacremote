import {expect,test,afterEach} from "vitest";
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,chmodSync,symlinkSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {UniversalExecutionLedger} from "../extensions/runtime/universal-execution-ledger.js";
import {reconcileRelease} from "../extensions/runtime/reconcile-release.js";
const dirs:string[]=[];
afterEach(()=>{for(const d of dirs.splice(0))rmSync(d,{recursive:true,force:true});});
function setup(){
 const dir=mkdtempSync(join(tmpdir(),"cdh-"));dirs.push(dir);
 const db=join(dir,"ledger.json");
 const ledger=new UniversalExecutionLedger(db);
 const evidence={approvalRequestId:"A",grantId:"G",transportRequestId:"T",projectId:"connector",
  status:"completed" as const,testsPassed:true,tag:"r-"+"a".repeat(16),fingerprint:"a".repeat(64),batch:"b".repeat(64),
  handoffSha256:"c".repeat(64),issuedAt:5,completedAt:6,action:"deploy" as const};
 const task=(id:string)=>{
  ledger.upsertTask({taskId:id,projectId:"connector",subjectId:"owner",executorId:"exec-mac-cdh-release",
    backend:"agentcore.antigravity",stage:"EXECUTING",workType:"docker_container_deploy"});
  ledger.bindApproval("owner","connector",id,{approvalRequestId:"A",executorId:"exec-mac-cdh-release",status:"pending",boundAt:2});
  ledger.recordExecutionReceipt("owner","connector",id,{transportRequestId:"T",status:"leased",uncertainExecution:false,recordedAt:5});
 };
 task("task-one");
 const path=join(dir,"releases",evidence.tag);mkdirSync(path,{recursive:true,mode:0o700});
 const file=join(path,"deployment-verified.json");
 const receipt={brokerRequestId:"T",tag:evidence.tag,batch:evidence.batch,handoff:evidence.handoffSha256,commit:"a".repeat(40),
  approvalPersistence:"verified",approvalSession:true,publicHealth:true,stateBackup:true,workerAuth:true};
 const put=(fields={})=>writeFileSync(file,JSON.stringify({...receipt,...fields}),{mode:0o600});
 put();
 const call=(fields={})=>reconcileRelease(ledger,"owner","task-one","T",{...evidence,...fields},dir,10);
 return {ledger,dir,file,db,task,put,call,evidence};
}
test("Windows rejects POSIX-only release evidence",()=>{
 if(process.platform==="win32")expect(setup().call()).toBeUndefined();
 else expect(setup().call({testsPassed:false})).toBeUndefined();
});
test("restore only with owner evidence plus independent deployment checks; idempotent across restart",()=>{
 const f=setup();const r=f.call();
 if(process.platform==="win32"){expect(r).toBeUndefined();return;}
 expect(r).toMatchObject({stage:"COMPLETED",authority:"none",automaticReplay:false,canReportCompletion:true});
 expect(reconcileRelease(new UniversalExecutionLedger(f.db),"owner","task-one","T",f.evidence,f.dir,11)).toEqual(r);
});
test("reject mismatch, failures, stale command and duplicate binding",()=>{
 const f=setup();
 for(const change of [{status:"failed"},{testsPassed:false},{transportRequestId:"other"},{approvalRequestId:"Z"},{action:"prepare"},{completedAt:15}])
   expect(f.call(change)).toBeUndefined();
 expect(reconcileRelease(f.ledger,"foreign","task-one","T",f.evidence,f.dir,10)).toBeUndefined();
 f.task("task-two");expect(f.call()).toBeUndefined();
 expect(f.ledger.getByTaskId("owner","task-one")?.stage).toBe("EXECUTING");
});
test("missing, substituted, untrusted or incomplete deployment receipt never finishes",()=>{
 const f=setup();
 for(const fields of [{batch:"x"},{brokerRequestId:"Y"},{publicHealth:false},{workerAuth:false},{stateBackup:false},{approvalSession:false}]){
  f.put(fields);expect(f.call()).toBeUndefined();
 }
 f.put();chmodSync(f.file,0o644);expect(f.call()).toBeUndefined();
 rmSync(f.file);expect(f.call()).toBeUndefined();if(process.platform==="win32")return;symlinkSync(f.db,f.file);expect(f.call()).toBeUndefined();
});
