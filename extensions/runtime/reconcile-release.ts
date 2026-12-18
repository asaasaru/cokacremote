import {closeSync, constants, fstatSync, lstatSync, openSync, readFileSync} from "node:fs";
import {join} from "node:path";
import type {ReleaseExecutionEvidence} from "./approval-broker.js";
import type {UniversalExecutionLedger} from "./universal-execution-ledger.js";

// Historical verification only. No grant, dispatch, automatic retry or state reconstruction.
export function reconcileRelease(ledger:UniversalExecutionLedger, owner:string, taskId:string,
  requestId:string, evidence:Omit<ReleaseExecutionEvidence,"subjectId">|undefined,
  stateDir:string, now:number) {
  const task=ledger.getByTaskId(owner,taskId,"connector");
  const e=evidence;
  if(!task || !e || !process.getuid || task.cancelled ||
    task.executorId!=="exec-mac-cdh-release" || task.backend!=="agentcore.antigravity" ||
    task.workType!=="docker_container_deploy" || task.transportRequestId!==requestId ||
    task.executionReceipt?.transportRequestId!==requestId ||
    task.approvalBinding?.approvalRequestId!==e.approvalRequestId ||
    task.approvalBinding?.executorId!==task.executorId ||
    !ledger.uniqueReleaseBinding(owner,taskId,requestId,e.approvalRequestId) ||
    e.projectId!=="connector" || e.action!=="deploy" || e.transportRequestId!==requestId ||
    e.status!=="completed" || e.testsPassed!==true || !e.completedAt ||
    e.issuedAt>e.completedAt || e.completedAt>now ||
    !/^[a-f0-9]{64}$/.test(e.fingerprint) || e.tag!=="r-"+e.fingerprint.slice(0,16) ||
    ![e.batch,e.handoffSha256].every(x=>/^[a-f0-9]{64}$/.test(x)))return;
  const previous=task.verificationReceipt;
  if(previous && !(task.stage==="COMPLETED" && previous.checksPassed && task.canReportCompletion))return;
  if(!previous && (!["EXECUTING","VERIFYING"].includes(task.stage) ||
    !["leased","queued","completed"].includes(task.executionReceipt.status) ||
    task.executionReceipt.errorCode || task.executionReceipt.errorMessage ||
    task.executionReceipt.testsPassed===false || task.executionReceipt.uncertainExecution))return;
  const uid=process.getuid();
  try{
    const dir=join(stateDir,"releases",e.tag);
    for(const path of [stateDir,join(stateDir,"releases"),dir]){
      const s=lstatSync(path);
      if(!s.isDirectory() || s.uid!==uid || (s.mode&0o077)!==0)return;
    }
    const fd=openSync(join(dir,"deployment-verified.json"),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{
      const s=fstatSync(fd);
      if(!s.isFile() || s.nlink!==1 || s.uid!==uid || (s.mode&0o077)!==0 || s.size>16384)return;
      const d=JSON.parse(readFileSync(fd,"utf8"));
      if(d.brokerRequestId!==requestId || d.tag!==e.tag || d.batch!==e.batch ||
         d.handoff!==e.handoffSha256 || d.approvalPersistence!=="verified" ||
         typeof d.commit!=="string" || !/^[a-f0-9]{40}$/.test(d.commit) ||
         ![d.publicHealth,d.approvalSession,d.workerAuth,d.stateBackup].every(v=>v===true))return;
    }finally{closeSync(fd);}
  }catch{return;}
  const verified=previous?task:ledger.verifyRetainedDeployment(owner,taskId,requestId,e.tag,now);
  return {decision:"VERIFIED_COMPLETE",taskId,stage:verified.stage,stageLabel:verified.stageLabel,
    verificationReceipt:verified.verificationReceipt,executionReceipt:verified.executionReceipt,
    receiptSource:"retained_release_evidence+deployment-verified",automaticReplay:false,
    authority:"none",canReportCompletion:verified.canReportCompletion};
}
