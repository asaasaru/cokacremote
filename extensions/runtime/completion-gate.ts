import fs from 'node:fs';
import path from 'node:path';
import {createHash, randomUUID} from 'node:crypto';
import {z} from 'zod';
import type {AgentCoreBroker, AgentCoreJob} from './agentcore-broker.js';
import {buildRfmWorkOrder, classifyExecutionFailure} from './recovery-workflow.js';

const lifecycleStateSchema = z.enum([
  'REQUESTED', 'PLANNING', 'VALIDATING', 'APPROVAL_REQUIRED', 'APPROVED',
  'EXECUTING', 'DIAGNOSING', 'RECOVERING', 'DELEGATING', 'VERIFYING',
  'RESUMING', 'COMPLETED', 'WAITING_USER', 'BLOCKED', 'CANCELLED',
]);

const id = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,95}$/);
const verifier = z.object({
  executable:z.string().regex(/^[A-Za-z0-9._+-]+$/),
  args:z.array(z.string().max(20000)).max(64).default([]),
}).strict();
const criterion = z.object({id,description:z.string().min(1).max(2000),verifier}).strict();
const inputSchema = z.discriminatedUnion('action',[
  z.object({action:z.literal('begin'),taskId:id,goal:z.string().min(1).max(8000),required:z.array(criterion).min(1).max(32),maxRecoveryAttempts:z.number().int().min(1).max(10).optional()}).strict(),
  z.object({action:z.literal('status'),taskId:id}).strict(),
  z.object({action:z.literal('verify'),taskId:id,checkId:id,requestId:z.string().uuid()}).strict(),
  z.object({action:z.literal('advance'),taskId:id,checkId:id,requestId:z.string().uuid()}).strict(),
  z.object({action:z.literal('diagnose'),taskId:id,failedStage:z.string().min(1).max(128).default('execution'),errorMessage:z.string().min(1).max(4000),errorCode:z.string().max(128).optional(),requestId:z.string().uuid().optional(),projectRoot:z.string().max(2048).optional()}).strict(),
  z.object({action:z.literal('finish'),taskId:id}).strict(),
  z.object({action:z.literal('pause'),taskId:id}).strict(),
  z.object({action:z.literal('resume'),taskId:id}).strict(),
  z.object({action:z.literal('cancel'),taskId:id}).strict(),
]);
const evidenceSchema=z.object({requestId:z.string().uuid(),verifiedAt:z.number(),outputSha256:z.string().regex(/^[a-f0-9]{64}$/)}).strict();
const recordSchema=z.object({
  version:z.literal(1),subjectId:z.string(),projectId:z.string(),taskId:id,
  goal:z.string(),required:z.array(criterion).min(1).max(32),createdAt:z.number(),
  state:z.enum(['ACTIVE','PAUSED','CANCELLED','COMPLETED']),evidence:z.record(z.string(),evidenceSchema),
  lifecycleState:lifecycleStateSchema.optional(),
  recoveryAttempts:z.number().int().nonnegative().optional(),
  maxRecoveryAttempts:z.number().int().min(1).max(10).optional(),
  lastFailure:z.object({
    category:z.string(),
    errorMessage:z.string(),
    at:z.number(),
    rfmWorkOrder:z.record(z.string(),z.unknown()).optional(),
  }).optional(),
}).strict();
type RecordState=z.infer<typeof recordSchema>;
const digest=(s:string)=>createHash('sha256').update(s).digest('hex');

export function executionProgress(job: Pick<AgentCoreJob,'status'|'result'|'nativeRequest'>) {
  let nextAction:string;
  let continuation:'wait'|'stop'|'resolve_blocker'|'reconcile'|'recover'|'verify'|'use_result';
  if(job.status==='queued'||job.status==='leased') {
    nextAction='POLL_EXECUTION_STATUS'; continuation='wait';
  } else if(job.status==='cancelled') {
    nextAction='STOP_CANCELLED'; continuation='stop';
  } else if(job.status==='blocked') {
    nextAction='RESOLVE_AUTHORIZED_BLOCKER'; continuation='resolve_blocker';
  } else if(job.status==='expired') {
    nextAction='INSPECT_STATE_BEFORE_RETRY'; continuation='reconcile';
  } else if(job.status==='failed'||job.result?.testsPassed===false||job.result?.errorCode) {
    nextAction='INSPECT_FAILURE_AND_RECOVER'; continuation='recover';
  } else if(job.status==='completed' && job.result?.testsPassed===true && !job.result?.deniedActions?.length && job.nativeRequest && (
    ['read','stat','list_dir'].includes(job.nativeRequest.op) ||
    (job.nativeRequest.op==='batch' && job.nativeRequest.items.every(item=>['read','stat'].includes(item.op)))
  )) {
    nextAction='USE_OPERATION_RESULT'; continuation='use_result';
  } else {
    nextAction='VERIFY_TASK_AND_CONTINUE'; continuation='verify';
  }
  const failureClassification =
    continuation === 'recover' && (job.result?.errorMessage || job.result?.errorCode)
      ? classifyExecutionFailure(job.result?.errorMessage ?? '', job.result?.errorCode)
      : undefined;
  const reportOnlyForbidden = continuation !== 'stop' && continuation !== 'use_result';
  const pauseRequiresCauseAndCountermeasure =
    continuation === 'recover' || continuation === 'resolve_blocker' || continuation === 'reconcile';
  return {nextAction,continuation,...(continuation==='use_result'?{operationComplete:true}:{}),canReportCompletion:false,completionScope:'operation',
    completionProfile:'completion-task-v1',automaticReplay:false,
    ...(reportOnlyForbidden?{reportOnlyForbidden:true}:{}),
    ...(pauseRequiresCauseAndCountermeasure?{pauseRequiresCauseAndCountermeasure:true}:{}),
    ...(failureClassification?{failureClassification}:{})};
}

/** Fail closed: only a server-verified immutable task contract can authorize completion. */
export class CompletionGate {
  constructor(private readonly directory:string) {}
  private file(subjectId:string,projectId:string,taskId:string) {
    return path.join(this.directory,digest(JSON.stringify([subjectId,projectId,taskId]))+'.json');
  }
  private save(file:string,record:RecordState) {
    fs.mkdirSync(this.directory,{recursive:true,mode:0o700});
    const temporary=file+'.tmp.'+randomUUID();
    try {
      const fd=fs.openSync(temporary,'wx',0o600);
      try {fs.writeFileSync(fd,JSON.stringify(record));fs.fsyncSync(fd);} finally {fs.closeSync(fd);}
      fs.renameSync(temporary,file);
    } finally {if(fs.existsSync(temporary))fs.unlinkSync(temporary);}
  }
  private response(record:RecordState) {
    const pending=record.required.filter(c=>!Object.hasOwn(record.evidence,c.id));
    const missing=pending.map(c=>c.id);
    const next=pending[0];
    const finished=record.state==='COMPLETED'&&pending.length===0;
    if(record.state==='COMPLETED'&&!finished)throw new Error('corrupt completion record');
    return {taskId:record.taskId,goal:record.goal,state:record.state,
      lifecycleState:finished?'COMPLETED':record.state==='CANCELLED'?'CANCELLED':record.state==='PAUSED'?'WAITING_USER':(record.lifecycleState??(missing.length?'EXECUTING':'VERIFYING')),
      recoveryAttempts:record.recoveryAttempts??0,
      maxRecoveryAttempts:record.maxRecoveryAttempts??3,
      lastFailure:record.lastFailure,
      required:record.required,
      missing,evidence:record.evidence,canReportCompletion:finished,
      nextAction:finished?'COMPLETE':record.state==='PAUSED'?'WAIT_FOR_USER_RESUME':record.state==='CANCELLED'?'STOP_CANCELLED':record.lifecycleState==='BLOCKED'?'STOP_RECOVERY_BUDGET_EXHAUSTED':record.lifecycleState==='WAITING_USER'?'WAIT_FOR_USER_ACTION':missing.length?'CONTINUE_REQUIRED_CHECKS':'FINISH_TASK',
      nextStep:record.state==='ACTIVE'&&next?{checkId:next.id,description:next.description,verifier:next.verifier}:null,
      completionScope:'task',automaticReplay:false};
  }
  handle(subjectId:string,projectId:string,input:unknown,broker:AgentCoreBroker) {
    const request=inputSchema.parse(input);
    const file=this.file(subjectId,projectId,request.taskId);
    let record:RecordState|undefined;
    try {
      if(!fs.lstatSync(file).isFile())throw new Error('invalid completion record file');
      record=recordSchema.parse(JSON.parse(fs.readFileSync(file,'utf8')));
    } catch(error) {
      if((error as NodeJS.ErrnoException).code!=='ENOENT')throw error;
    }
    if(record&&(record.subjectId!==subjectId||record.projectId!==projectId||record.taskId!==request.taskId))throw new Error('completion owner mismatch');
    if(request.action==='begin') {
      const ids=request.required.map(c=>c.id);
      if(new Set(ids).size!==ids.length)throw new Error('duplicate completion criteria');
      if(record) {
        if(record.goal!==request.goal||JSON.stringify(record.required)!==JSON.stringify(request.required))throw new Error('completion contract is immutable; create a new task');
      } else {
        record={version:1,subjectId,projectId,taskId:request.taskId,goal:request.goal,
          required:request.required,createdAt:Date.now(),state:'ACTIVE',evidence:{},
          lifecycleState:'EXECUTING',recoveryAttempts:0,maxRecoveryAttempts:request.maxRecoveryAttempts??3};
        this.save(file,record);
      }
    }
    if(!record)throw new Error('completion task not registered for this caller/project');
    if(request.action==='pause') {
      if(record.state==='COMPLETED'||record.state==='CANCELLED')throw new Error('closed completion task cannot be paused');
      if(record.state!=='PAUSED'){record.state='PAUSED';record.lifecycleState='WAITING_USER';this.save(file,record);}
      return this.response(record);
    }
    if(request.action==='resume') {
      if(record.state==='CANCELLED')throw new Error('cancelled completion task cannot be resumed');
      if(record.state==='COMPLETED')throw new Error('completed task cannot be resumed');
      if(record.state==='PAUSED'||record.lifecycleState==='BLOCKED'||record.lifecycleState==='WAITING_USER'){
        record.state='ACTIVE';record.lifecycleState='RESUMING';this.save(file,record);
      }
      return this.response(record);
    }
    if(request.action==='cancel') {
      if(record.state==='COMPLETED')throw new Error('completed task cannot be cancelled');
      if(record.state!=='CANCELLED'){record.state='CANCELLED';record.lifecycleState='CANCELLED';this.save(file,record);}
      return this.response(record);
    }
    if(request.action==='diagnose') {
      if(record.state==='COMPLETED'||record.state==='CANCELLED')throw new Error('closed completion task cannot be diagnosed');
      const attempts=(record.recoveryAttempts??0)+1;
      const maxAttempts=record.maxRecoveryAttempts??3;
      const classification=classifyExecutionFailure(request.errorMessage,request.errorCode);
      const rfmWorkOrder=buildRfmWorkOrder({
        originalTaskId:record.taskId,
        originalGoal:record.goal,
        failedStage:request.failedStage,
        requestId:request.requestId,
        errorCode:request.errorCode,
        errorMessage:request.errorMessage,
        projectId,
        projectRoot:request.projectRoot??'',
        resumePoint:`check:${record.required.find(c=>!Object.hasOwn(record!.evidence,c.id))?.id??'finish'}`,
      });
      record.recoveryAttempts=attempts;
      record.lastFailure={category:classification.category,errorMessage:request.errorMessage,at:Date.now(),rfmWorkOrder:rfmWorkOrder as unknown as Record<string,unknown>};
      record.lifecycleState=classification.isSecurityBoundary?'WAITING_USER':attempts>maxAttempts?'BLOCKED':classification.selfRecoverable?'RECOVERING':'DELEGATING';
      this.save(file,record);
      return this.response(record);
    }
    if(record.state==='PAUSED'&&request.action!=='status'&&request.action!=='begin')throw new Error('completion task is paused');
    if(record.state==='CANCELLED'&&request.action!=='status'&&request.action!=='begin')throw new Error('completion task is cancelled');
    if(request.action==='verify'||request.action==='advance') {
      const attached=Object.hasOwn(record.evidence,request.checkId)?record.evidence[request.checkId]:undefined;
      if(request.action==='advance'&&attached?.requestId===request.requestId)return this.response(record);
      if(record.state==='COMPLETED')throw new Error('completion task already closed');
      if(request.action==='advance'&&attached)throw new Error('criterion already has a different receipt');
      const check=record.required.find(c=>c.id===request.checkId);
      if(!check)throw new Error('unknown required check');
      const job=broker.getForSubject(request.requestId,subjectId);
      if(!job||job.projectId!==projectId||job.issuedAt<record.createdAt)throw new Error('evidence owner/project/time mismatch');
      if(job.status!=='completed'||job.result?.testsPassed!==true||job.result.errorCode||job.result.deniedActions?.length)throw new Error('evidence execution did not succeed');
      const native=job.nativeRequest;
      if(native?.op!=='exec'||native.executable!==check.verifier.executable||JSON.stringify(native.args)!==JSON.stringify(check.verifier.args))throw new Error('evidence does not match registered verifier');
      let output;
      try {output=JSON.parse(job.result.output??'');} catch {throw new Error('invalid verification result');}
      if(output?.returncode!==0||output?.timedOut!==false||output?.cancelled!==false)throw new Error('verification command failed or result incomplete');
      if(Object.entries(record.evidence).some(([key,e])=>key!==check.id&&e.requestId===job.requestId))throw new Error('evidence already used for another check');
      record.evidence[check.id]={requestId:job.requestId,verifiedAt:Date.now(),outputSha256:digest(job.result.output!)};
      if(request.action==='advance'&&record.required.every(c=>Object.hasOwn(record!.evidence,c.id))) {
        record.state='COMPLETED';
      }
      this.save(file,record);
    }
    if(request.action==='finish'&&record.required.every(c=>Object.hasOwn(record!.evidence,c.id))) {
      record.state='COMPLETED';this.save(file,record);
    }
    return this.response(record);
  }
}
