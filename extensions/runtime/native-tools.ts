import path from "node:path";
import {nativeAbsolutePath,nativePathSafe,nativePathWithin,nativePathForRoot,nativeProjectSlug,resolveNativeTargetCandidate} from "./execution-core.js";
import type {ApprovalBroker} from "./approval-broker.js";
import {
  CapabilityPolicyEngine,
  evaluateUnifiedAuthority,
  grantMatches,
  grantScopeDigest,
  isProjectLocalExecutable,
  SCOPED_SHELL_EXECUTABLES,
  validNativeExecutionBinding,
  type CapabilityRequest,
  type NativeExecutionBinding,
} from "./capability-policy.js";
import {getPolicyProfile} from "./policy-profiles.js";
import {enforcePrincipalPolicy,principalPolicyForSubject,principalWorkspaceAllowed,principalApprovalEligible,principalWithin,principalExecRuntimeMetadata,principalApprovalProfile} from "./principal-policy.js";
import fs from 'node:fs';
import {executionProgress} from './completion-gate.js';
import {createHash} from 'node:crypto';
import * as z from 'zod/v4';
import type {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js';
import {authenticatedSubject} from '../../src/auth.js';
import type {AppConfig} from './config.js';
import type {AgentCoreBroker,AgentCoreDeviceRegistration} from './agentcore-broker.js';
import {runTool} from '../../src/tool-result.js';
import {TOOL_ANNOTATIONS,toolAuthMetadata} from '../../src/tool-metadata.js';
import {inspectNativePermissionPreflight} from './permission-preflight.js';
import {isIsolatedPilot, isolatedPilotDenial, isolatedPilotCommandMatches} from './isolated-pilot-policy.js';
import type {ExecutorRegistry} from './executor-registry.js';
import {buildActionableRemediation} from './universal-execution-ledger.js';

export type ExecutionLifecycleState =
  | 'REQUESTED'
  | 'PLANNING'
  | 'VALIDATING'
  | 'APPROVAL_REQUIRED'
  | 'APPROVED'
  | 'EXECUTING'
  | 'DIAGNOSING'
  | 'RECOVERING'
  | 'DELEGATING'
  | 'VERIFYING'
  | 'RESUMING'
  | 'COMPLETED'
  | 'WAITING_USER'
  | 'BLOCKED'
  | 'CANCELLED';

function mapJobStatusToLifecycleState(status: string | undefined): ExecutionLifecycleState {
  if (status === 'completed') return 'COMPLETED';
  if (status === 'failed') return 'RECOVERING';
  if (status === 'cancelled') return 'CANCELLED';
  if (status === 'blocked') return 'BLOCKED';
  return 'EXECUTING';
}

const approvalRequestId=z.string().uuid().optional().describe("Human approval ID for exact Native scope.");
const read=z.object({approvalRequestId,op:z.enum(['read','stat']),path:z.string().min(1).max(2048),offset:z.number().int().nonnegative().optional(),maxBytes:z.number().int().min(1).max(131072).optional()}).strict();
const nativeExecutableSchema=z.string().min(1).max(256).refine(v=>/^[A-Za-z0-9._+-]+$/.test(v)||isProjectLocalExecutable(v),"Executable must be a bare name or project-local runtime path (.venv/bin/*, node_modules/.bin/*, bin/*)");
const listDir=z.object({approvalRequestId,op:z.literal('list_dir'),path:z.string().min(1).max(2048).default('.'),depth:z.number().int().min(1).max(3).default(1),limit:z.number().int().min(1).max(500).default(200)}).strict();
const mkdirOp=z.object({approvalRequestId,op:z.literal('mkdir'),path:z.string().min(1).max(2048),parents:z.boolean().default(true)}).strict();
const copyOp=z.object({approvalRequestId,op:z.literal('copy'),source:z.string().min(1).max(2048),destination:z.string().min(1).max(2048),overwrite:z.boolean().default(false)}).strict();
const moveOp=z.object({approvalRequestId,op:z.literal('move'),source:z.string().min(1).max(2048),destination:z.string().min(1).max(2048),overwrite:z.boolean().default(false)}).strict();
const writeOp=z.object({approvalRequestId,op:z.literal('write'),path:z.string().min(1).max(2048),content:z.string().max(262144),expectedSha256:z.union([z.literal('absent'),z.string().regex(/^[a-f0-9]{64}$/)]),createParents:z.boolean().optional()}).strict();
const patchOp=z.object({approvalRequestId,op:z.literal('patch'),path:z.string().min(1).max(2048),target:z.string().min(1).max(65536),replacement:z.string().max(131072),replaceAll:z.boolean().optional(),expectedSha256:z.string().regex(/^[a-f0-9]{64}$/)}).strict();
const execOp=z.object({approvalRequestId,op:z.literal('exec'),executable:nativeExecutableSchema,args:z.array(z.string().max(20000)).max(64).default([]),timeoutSec:z.number().int().min(1).max(3600).optional(),cleanup:z.literal('tvauto-tradingview').optional()}).strict();
const trashOp=z.object({approvalRequestId,op:z.literal('trash'),paths:z.array(z.string().min(1).max(2048)).min(1).max(200)}).strict();
const cleanCacheOp=z.object({approvalRequestId,op:z.literal('clean_cache'),paths:z.array(z.string().min(1).max(2048)).min(1).max(50)}).strict();
const pipelineStepSchema=z.discriminatedUnion('op',[read,listDir,mkdirOp,copyOp,moveOp,writeOp,patchOp,execOp,trashOp,cleanCacheOp]);
export const nativeRequestSchema=z.discriminatedUnion('op',[
  read,
  listDir,
  mkdirOp,
  copyOp,
  moveOp,
  writeOp,
  patchOp,
  execOp,
  z.object({approvalRequestId,op:z.literal('batch'),items:z.array(read).min(1).max(16)}).strict(),
  z.object({approvalRequestId,op:z.literal('pipeline'),steps:z.array(pipelineStepSchema).min(1).max(16),stopOnError:z.boolean().default(true),subroot:z.string().min(1).max(2048).optional()}).strict(),
  trashOp,
  cleanCacheOp,
]);
// Flat model-facing envelope avoids repeating the operation union for each
// pipeline step. The authoritative strict union is still parsed before any
// permission decision or dispatch; no execution capability is removed.
const compactNativeStepSchema=z.object({
  op:z.enum(['read','stat','list_dir','mkdir','copy','move','write','patch','exec','trash','clean_cache']),
  approvalRequestId:z.string().uuid().optional(),
  path:z.string().min(1).max(2048).optional(),
  offset:z.number().int().nonnegative().optional(),
  maxBytes:z.number().int().min(1).max(131072).optional(),
  depth:z.number().int().min(1).max(3).optional(),
  limit:z.number().int().min(1).max(500).optional(),
  parents:z.boolean().optional(),
  source:z.string().min(1).max(2048).optional(),
  destination:z.string().min(1).max(2048).optional(),
  overwrite:z.boolean().optional(),
  content:z.string().max(262144).optional(),
  expectedSha256:z.union([z.literal('absent'),z.string().regex(/^[a-f0-9]{64}$/)]).optional(),
  createParents:z.boolean().optional(),
  target:z.string().min(1).max(65536).optional(),
  replacement:z.string().max(131072).optional(),
  replaceAll:z.boolean().optional(),
  executable:nativeExecutableSchema.optional(),
  args:z.array(z.string().max(20000)).max(64).optional(),
  timeoutSec:z.number().int().min(1).max(3600).optional(),
  cleanup:z.literal('tvauto-tradingview').optional(),
  paths:z.array(z.string().min(1).max(2048)).min(1).max(200).optional(),
}).strict();
export const compactNativeRequestSchema=compactNativeStepSchema.extend({
  op:z.enum(['read','stat','list_dir','mkdir','copy','move','write','patch','exec','trash','clean_cache','batch','pipeline']),
  items:z.array(read).min(1).max(16).optional(),
  steps:z.array(compactNativeStepSchema).min(1).max(16).optional(),
  stopOnError:z.boolean().optional(),
  subroot:z.string().min(1).max(2048).optional(),
}).strict();
const compactNativeRequestDescription="Fields by op: read/stat=path[,offset,maxBytes]; list_dir=[path,depth,limit]; mkdir=path[,parents]; copy/move=source,destination[,overwrite]; write=path,content,expectedSha256[,createParents]; patch=path,target,replacement,expectedSha256[,replaceAll]; exec=executable[,args,timeoutSec,cleanup]; trash/clean_cache=paths; batch=items(read/stat); pipeline=steps[,stopOnError,subroot]. Exact original operation validation and approval checks still apply.";

export type NativeRequest=z.infer<typeof nativeRequestSchema>;
export function extractNativePaths(r:NativeRequest):string[] {
  if(r.op==='batch')return r.items.map(x=>x.path);
  if(r.op==='pipeline'){
    const out:string[]=[];
    if(r.subroot)out.push(r.subroot);
    for(const step of r.steps){
      if(step.op==='trash'||step.op==='clean_cache')out.push(...step.paths);
      else if(step.op==='copy'||step.op==='move')out.push(step.source,step.destination);
      else if(step.op!=='exec')out.push(step.path);
    }
    return out;
  }
  if(r.op==='trash'||r.op==='clean_cache')return r.paths;
  if(r.op==='copy'||r.op==='move')return [r.source,r.destination];
  if(r.op==='exec')return [];
  return [r.path];
}
function validateNativePaths(paths:readonly string[],root:string,dataRoots:readonly string[]) {
  for(const p of paths){
    const resolved=nativePathForRoot(p,root);
    if(!nativePathWithin(resolved,root)&&!dataRoots.some(r=>principalWithin(resolved,r)))
      throw new Error('path outside registered project');
  }
}
const names=['native','read','write','exec','batch','shortWait','fastPolling','agy','agyReview','adaptiveTime','metrics','rdcFallback','autoRouting','cancel','nativeConcurrency','localBroker'] as const;
const featureSchema=z.object({...Object.fromEntries(names.map(k=>[k,z.boolean()])) as Record<typeof names[number],z.ZodBoolean>,localBroker:z.boolean().default(false)}).strict();
const optionsSchema=z.object({version:z.literal(1),combination:z.object({mode:z.enum(['C','CR','CA','CRA']),selection:z.enum(['auto','manual']),priority:z.enum(['balanced','speed','calls'])}).default({mode:'CRA',selection:'auto',priority:'balanced'}),features:featureSchema,managedRoots:z.array(z.string().min(1)).max(32),commands:z.array(z.string().regex(/^[A-Za-z0-9._+-]+$/)).max(128),timing:z.object({hardMaxSec:z.number().int().min(1).max(3600),nativeTimeoutSec:z.number().int().min(1).max(3600),fastPollSec:z.number().min(.1).max(5),shortWaitMs:z.number().int().min(0).max(45000)}),routing:z.object({preferred:z.enum(['auto','native','rdc','agy']),nativeP95Ms:z.number().nonnegative().nullable(),rdcP95Ms:z.number().nonnegative().nullable(),measurementDeviceId:z.string().nullable().default(null),measuredAt:z.number().int().nonnegative().nullable().default(null),samples:z.number().int().nonnegative().default(0)}),costs:z.record(z.string(),z.number().nonnegative().nullable()),continuity:z.object({autoContinue:z.boolean(),autoRegisterHandoffs:z.boolean().optional(),autoRecovery:z.boolean(),authorizedFallback:z.boolean(),parallelIsolation:z.boolean(),checkpoint:z.boolean(),completionGate:z.boolean(),askOnlyWhenNecessary:z.boolean()}).optional()}).strict();
export function executionOptions(){
  const name=process.env.COKA_EXECUTION_OPTIONS_FILE;
  if(!name)return optionsSchema.parse({version:1,features:Object.fromEntries(names.map(n=>[n,['agy','agyReview','rdcFallback'].includes(n)])),managedRoots:[],commands:[],timing:{hardMaxSec:3600,nativeTimeoutSec:60,fastPollSec:.25,shortWaitMs:0},routing:{preferred:'rdc',nativeP95Ms:null,rdcP95Ms:null},costs:{}});
  const o=optionsSchema.parse(JSON.parse(fs.readFileSync(name,'utf8')));
  o.features.rdcFallback=o.features.rdcFallback&&o.combination.mode.includes('R');
  o.features.agy=o.features.agy&&o.combination.mode.includes('A');
  o.features.agyReview=o.features.agyReview&&o.features.agy;
  return o;
}
function within(value:string,root:string){
  const norm=(s:string)=>s.replace(/\\/g,'/').replace(/\/+$/,'');
  let v=norm(value),r=norm(root);
  if(/^[A-Za-z]:/.test(r)){v=v.toLowerCase();r=r.toLowerCase();}
  return v===r||v.startsWith(r+'/');
}
function nativeApprovalBinding(device:AgentCoreDeviceRegistration,subjectId:string,root:string,executable:string):NativeExecutionBinding|undefined {
  const digest=device.otpExecutableDigests?.[executable];
  if(device.otpPinMode!=="pinned"||!digest||!device.releaseVerified||!device.releaseId||!device.manifestDigest)return undefined;
  const options=executionOptions();
  const principal=principalPolicyForSubject(subjectId);
  const policy={profile:getPolicyProfile("coka-base"),managedRoots:options.managedRoots,commands:options.commands,
    features:{native:options.features.native,exec:options.features.exec},combination:options.combination,
    principalPolicyDigest:principal?.digest??null};
  const binding:NativeExecutionBinding={deviceId:device.deviceId,projectRoot:root,executable,executableSha256:digest,
    workerReleaseId:device.releaseId,workerManifestDigest:device.manifestDigest,
    serverPolicyDigest:createHash("sha256").update(JSON.stringify(policy)).digest("hex")};
  return validNativeExecutionBinding(binding)?binding:undefined;
}
/**
 * Server-derived binding for an explicitly requested Native task scope.
 * Never convert an existing legacy grant, trust client-supplied attestation,
 * widen an argv, or attach a general multi-device/workflow grant.
 */
export function bindNativeTaskScope(broker:AgentCoreBroker,request:CapabilityRequest):CapabilityRequest {
  const scope=request.taskScope;
  const commands=scope?.commandSpecs;
  if(request.profileId!=="coka-base" || request.capability!=="host.exec" ||
     request.task!=="project.exec" || !request.workflowId || !request.planId ||
     !/^[a-f0-9]{64}$/i.test(request.planSha256??"") || !scope ||
     scope.capabilities.length!==1 || scope.capabilities[0]!=="host.exec" ||
     scope.paths.length!==1 || scope.paths[0]!==request.path ||
     scope.tasks?.length!==1 || scope.tasks[0]!=="project.exec" ||
     scope.networkTargets?.length || request.networkTarget || request.writeTargets?.length ||
     request.command || request.nativeBinding || !commands?.length) {
    throw new Error("Native task scope requires one exact project root, host.exec and explicit argv");
  }
  const executable=commands[0]!.executable;
  if(commands.some(c=>c.executable!==executable) ||
     new Set(commands.map(c=>JSON.stringify(c.args))).size!==commands.length ||
     executable==="muse-ops") {
    throw new Error("Native task scope requires distinct argv for one pinned executable");
  }
  const options=executionOptions();
  // Plan-approved scopes (MCP_WEB_PLAN_APPROVAL_SCOPES, e.g. connector:npm) may use
  // the Native task scope even when the executable is generally permitted or the
  // subject holds a principal policy: the human Plan approval itself is the
  // authorization, and all other bindings (exact argv, single root, pin,
  // worker attestation, one-time use, TTL) still apply. Non-approved scopes
  // keep the original rejection so they must use their permitted/principal route.
  const planApproved=(process.env.MCP_WEB_PLAN_APPROVAL_SCOPES ?? "").split(",")
    .map(x=>x.trim()).includes(request.projectId + ":" + executable);
  if(!options.features.native || !options.features.exec ||
     (!planApproved && (options.commands.includes(executable) || principalPolicyForSubject(request.subjectId)))) {
    throw new Error("Native task scope is not eligible; use existing permitted or principal-specific route");
  }
  const entries=broker.activeDevices().filter(d=>d.nativeDirect&&d.backends.includes("agentcore.native"))
    .flatMap(d=>d.projects.filter(p=>p.projectId===request.projectId &&
      p.root===request.path && options.managedRoots.some(r=>within(p.root,r))).map(p=>({device:d,project:p})));
  if(entries.length!==1)throw new Error("Native task scope requires one exact registered device and root");
  const {device,project}=entries[0]!;
  if(isIsolatedPilot(project.projectId,device.deviceId)){
    const denial=isolatedPilotDenial({projectId:project.projectId,deviceId:device.deviceId,root:project.root,op:"exec",executable,args:commands[0]!.args});
    if(denial||commands.length!==1)throw new Error(denial??"Isolated Plan requires one exact command");
  }
  if(!device.otpExecutables?.includes(executable))throw new Error("Native task scope executable is not pinned");
  const binding=nativeApprovalBinding(device,request.subjectId,project.root,executable);
  if(!binding)throw new Error("Native task scope requires verified worker attestation");
  return {...request,command:structuredClone(commands[0]!),nativeBinding:binding};
}

/**
 * Route ordinary, already-permitted Native operations away from the generic
 * approval broker. Advice is not a grant, and submitNative/worker remain the
 * authority. Do not reinterpret a CPAA/workflow/task scope as direct access.
 */
export function ordinaryNativeCapabilityAdvice(
  broker:AgentCoreBroker, approvals:ApprovalBroker, request:CapabilityRequest,
):Record<string,unknown>|undefined {
  if(request.profileId!=="coka-base" || request.workflowId || request.planId ||
     request.planSha256 || request.taskScope || request.nativeBinding ||
     request.writeTargets?.length || request.networkTarget || !request.path ||
     principalPolicyForSubject(request.subjectId) ||
     !["host.read","host.write","host.exec"].includes(request.capability))return undefined;
  const o=executionOptions();
  const op=request.capability==="host.read"?"read":request.capability==="host.write"?"write":"exec";
  if(!o.features.native || !o.features[op] ||
     request.path.split(/[\\/]/).includes("..") ||
     !(/^(\/|[A-Za-z]:[\\/])/.test(request.path)))return undefined;
  const matches=broker.activeDevices().filter(d=>d.nativeDirect&&d.backends.includes("agentcore.native"))
    .flatMap(d=>d.projects.filter(p=>p.projectId===request.projectId &&
      o.managedRoots.some(root=>within(p.root,root)) && within(request.path!,p.root))
      .map(p=>({device:d,project:p})));
  if(matches.length!==1)return undefined;
  const {device,project}=matches[0]!;
  if(op==="exec" && (!request.command || request.path!==project.root ||
      request.command.executable==="muse-ops"))return undefined;
  if(op!=="exec" && request.command)return undefined;
  // Do not advertise sensitive paths as routine; the actual worker performs
  // its independent path and access validation even for ordinary advice.
  if(op!=="exec" && request.path.split(/[\\/]/).some(part=>
    [".git",".ssh","credentials","secrets","local-config"].includes(part.toLowerCase())||
    part.toLowerCase().startsWith(".env")||/\.(pem|key)$/i.test(part)))return undefined;
  const binding=op==="exec"?nativeApprovalBinding(device,request.subjectId,project.root,request.command!.executable):undefined;
  const preflight=inspectNativePermissionPreflight({
    subjectId:request.subjectId,projectId:project.projectId,projectRoot:project.root,device,op,
    executable:request.command?.executable,args:request.command?.args,
    paths:op==="exec"?[]:[request.path],allowlistedCommands:o.commands,
    nativeBinding:binding,approvals,
  });
  if(preflight.decision==="ALLOW")return {decision:"NATIVE_DIRECT_REQUIRED",
    nextAction:"USE_NATIVE_DIRECT",requiredProfile:"native-direct-v1",preflight,
    reason:"Already permitted registered Native operation; no extra capability grant or OTP is required."};
  if(preflight.decision==="REUSE")return {decision:"NATIVE_DIRECT_REQUIRED",
    nextAction:"REUSE_EXISTING_APPROVAL",requiredProfile:"native-direct-v1",
    approvalRequestId:preflight.reusableGrant?.requestId,preflight,
    reason:"Reuse the existing exact Native approval instead of issuing a duplicate request."};
  if(op==="exec" && device.otpPinMode==="pinned")return {
    decision:preflight.decision==="APPROVAL_REQUIRED"?"NATIVE_SCOPED_APPROVAL_REQUIRED":"BLOCKED_POLICY",
    nextAction:preflight.decision==="APPROVAL_REQUIRED"?"USE_NATIVE_HOST_REQUEST":"INSPECT_NATIVE_PREFLIGHT",
    requiredProfile:"native-direct-v1",preflight,
    reason:"The Native route must apply its existing target-binding and security checks; no legacy grant was created."};
  return undefined;
}

export function preferredRoute(){
  // Recommendation and execution planning share the same intent, feature and freshness checks.
  return executionPlan({intent:'direct'}).executor;
}
export const executionIntentSchema=z.object({intent:z.enum(['direct','gui','complex','review','repair']).default('direct'),priority:z.enum(['balanced','speed','calls']).optional(),deviceId:z.string().max(128).optional()}).strict();
export function executionPlan(input:unknown, runtime?:{rdcMonthlyQuotaBlocked?:boolean}){
  const i=executionIntentSchema.parse(input),o=executionOptions(),f=o.features;
  const priority=i.priority??o.combination.priority;
  const fresh=o.routing.measuredAt!==null&&Date.now()-o.routing.measuredAt>=0&&Date.now()-o.routing.measuredAt<=86400000&&o.routing.samples>=5&&Boolean(i.deviceId)&&i.deviceId===o.routing.measurementDeviceId;
  let executor='disabled',reason='no permitted executor';
  if(i.intent==='gui'||i.intent==='repair'){if(f.rdcFallback){executor='rdc';reason='host interaction or repair';}}
  else if(i.intent==='review'){if(f.agy&&f.agyReview){executor='agy';reason='independent review requested';}}
  else if(o.combination.selection==='manual'||!f.autoRouting||o.routing.preferred!=='auto'){
    const p=o.routing.preferred;executor=p==='native'&&f.native?'native':p==='rdc'&&f.rdcFallback?'rdc':p==='agy'&&f.agy?'agy':'disabled';reason='manual preference';
  }else if(i.intent==='complex'&&f.agy){executor='agy';reason='complex implementation delegated';}
  else if(priority==='speed'&&fresh&&f.rdcFallback&&o.routing.nativeP95Ms!==null&&o.routing.rdcP95Ms!==null&&o.routing.rdcP95Ms<o.routing.nativeP95Ms){executor='rdc';reason='measured speed preference';}
  else if(f.native){executor='native';reason='direct execution avoids an extra model/relay call';}
  else if(f.rdcFallback){executor='rdc';reason='native disabled before dispatch';}
  else if(f.agy){executor='agy';reason='only delegation enabled';}
  if (runtime?.rdcMonthlyQuotaBlocked && executor==='rdc') {
    return {combination:o.combination.mode,selection:f.autoRouting?o.combination.selection:'manual',priority,intent:i.intent,deviceId:i.deviceId,
      executor:'disabled',reason:'Verified RDC monthly quota exhausted; never repeat RDC until a trusted health recovery.',
      nextAction:i.intent==='gui'||i.intent==='repair'?'AWAIT_GUI_CAPABLE_EXECUTOR':'EVALUATE_PROJECT_SCOPED_AGENTCORE_ROUTE',
      prerequisite:'Verify project registration, capability grant, original task outcome and existing workflow approvals.',
      automaticReplay:false,pricingKnown:false,speedMeasurementUsable:false};
  }
  return {combination:o.combination.mode,selection:f.autoRouting?o.combination.selection:'manual',priority,intent:i.intent,deviceId:i.deviceId,executor,reason,
    nextAction:executor==='native'?'USE_NATIVE_DIRECT':executor==='rdc'?'INVOKE_AUTHORIZED_RDC':executor==='agy'?'USE_CA_WORKFLOW_WITH_EXISTING_APPROVALS':'STOP',
    prerequisite:executor==='rdc'?'verify target RDC connection':executor==='agy'?'verify target AGY model/account and approved plan':null,
    automaticReplay:false,pricingKnown:false,speedMeasurementUsable:fresh};
}
export function callerExecutionMetadata(subjectId:string,input:unknown={},runtime?:{rdcMonthlyQuotaBlocked?:boolean}) {
  const options=executionOptions();
  const principal=principalPolicyForSubject(subjectId);
  if(!principal)return {options,preferredRoute:preferredRoute(),executionPlan:executionPlan(input,runtime),principalAccess:undefined};
  const entry=principal.entry;
  const read=options.features.native&&options.features.read&&!entry.revoked&&entry.capabilities.includes("host.read");
  const write=options.features.native&&options.features.write&&!entry.revoked&&entry.capabilities.includes("host.write");
  const exec=options.features.native&&options.features.exec&&!entry.revoked&&entry.capabilities.includes("host.exec")&&entry.exec.enabled;
  const capabilities=[...(read?["host.read"]:[]),...(write?["host.write"]:[]),...(exec?["host.exec"]:[])];
  options.features={...options.features,native:read||write||exec,read,write,batch:options.features.batch&&read,exec,agy:false,agyReview:false,rdcFallback:false};
  if(!exec)options.commands=[];
  options.routing.preferred="native";
  options.combination={...options.combination,mode:"C",selection:"manual"};
  options.managedRoots=options.managedRoots.flatMap(root=>within(root,entry.root)?[root]:within(entry.root,root)?[entry.root]:[]);
  const principalAccess={...principalExecRuntimeMetadata(entry),managedOperations:exec?{executable:"muse-ops",actions:["submit","status","wait","stop","service-status","service-stop","service-restart"],resultField:"managed",serviceChangesRequireOtp:true,runbook:"operations/MUSE_OPERATIONS_RUNBOOK.md"}:null,root:entry.root,dataRoots:entry.dataRoots,otpWriteRoots:entry.otpWriteRoots,capabilities,execEnabled:exec,execIsolation:entry.exec.enabled?entry.exec.isolation:null,revoked:entry.revoked,requiredProfile:"native-direct-v1",preferredTools:["host_request","host_file_read","host_file_write_cas"],legacyWorkspaceToolsAllowed:principalWorkspaceAllowed(entry),workspaceRoot:principalWorkspaceAllowed(entry)?"/work/sandbox":null,workspacePreferredTools:principalWorkspaceAllowed(entry)?["list_directory","read_file","write_file","exec_command"]:[],delegationAllowed:true,mkdirSupported:true,deleteSupported:false,trashSupported:true,cleanCacheSupported:true,pipelineSupported:true,protectedReadPaths:entry.protectedReadPaths,protectedWritePaths:entry.protectedWritePaths};
  const intent=executionIntentSchema.parse(input);
  const fileIntent=intent.intent==="direct"||intent.intent==="complex";
  const available=fileIntent&&(read||write||exec)&&options.managedRoots.length>0;
  const plan={combination:"C",selection:"manual",priority:intent.priority??options.combination.priority,intent:intent.intent,deviceId:intent.deviceId,executor:available?"native":"disabled",reason:entry.revoked?"Operator registration is revoked.":exec?"Registered Native file operations and OS-confined host execution are enabled; delegation remains disabled.":"Registered access is limited to bounded Native file operations; host exec and delegation are disabled.",nextAction:available?(exec?"USE_NATIVE_DIRECT":"USE_NATIVE_DIRECT_FILE_OPERATIONS"):"STOP",prerequisite:null,automaticReplay:false,pricingKnown:false,speedMeasurementUsable:false,hostExecAllowed:exec,principalAccess};
  return {options,preferredRoute:available?(exec?"native":"native-files-only"):"disabled",executionPlan:plan,principalAccess};
}

const servicePath=z.string().min(1).max(2048).refine(value=>path.isAbsolute(value)&&path.normalize(value)===value,"Canonical service path required");
const serviceRegistrySchema=z.object({version:z.literal(1),services:z.array(z.object({id:z.string().min(1).max(128),label:z.string().min(1).max(256),plistPath:servicePath,protectionPath:servicePath,riskTier:z.enum(["standard","critical"]).optional(),subjects:z.array(z.string().min(1).max(256)).min(1).max(128)}).strict()).max(128)}).strict();
function managedServiceTarget(subjectId:string,req:NativeRequest):string|undefined{
  if(req.op!=="exec"||req.executable!=="muse-ops"||!req.args[0]?.startsWith("service-"))return undefined;
  const action=req.args[0];
  if(!["service-status","service-stop","service-restart"].includes(action)||req.args.length!==2)throw new Error("Invalid managed service action or arguments");
  // Match the Native worker's exact service ID grammar before any OTP is issued.
  const payload=z.object({serviceId:z.string().regex(/^[a-z][a-z0-9_-]{0,63}$/),registrySha256:z.string().regex(/^[a-f0-9]{64}$/).optional()}).strict().parse(JSON.parse(req.args[1]!));
  if(action!=="service-status"&&!payload.registrySha256)throw new Error("Managed service mutation requires registrySha256 from service-status");
  const policyFile=process.env.COKA_PRINCIPAL_POLICY_FILE;
  if(!policyFile||!path.isAbsolute(policyFile))throw new Error("Managed service registry requires operator policy configuration");
  const registryFile=path.join(path.dirname(policyFile),"managed-services.json");
  let raw:Buffer;
  try{
    const fd=fs.openSync(registryFile,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    try{
      const stat=fs.fstatSync(fd);
      if(!stat.isFile()||stat.size>65536||(stat.mode&0o077)!==0||(process.getuid&&stat.uid!==0&&stat.uid!==process.getuid()))throw new Error("Unsafe managed service registry");
      raw=fs.readFileSync(fd);if(raw.length>65536)throw new Error("Oversized managed service registry");
    }finally{fs.closeSync(fd);}
  }catch{throw new Error("Managed service registry missing or unsafe");}
  const registry=serviceRegistrySchema.parse(JSON.parse(raw.toString("utf8")));
  if(new Set(registry.services.map(service=>service.id)).size!==registry.services.length)throw new Error("Duplicate managed service registry ID");
  const service=registry.services.find(service=>service.id===payload.serviceId);
  if(!service||(!service.subjects.includes(subjectId)&&!(subjectId.startsWith("oauth:")&&service.subjects.includes("oauth:*"))))throw new Error("Managed service is not registered for this principal");
  if(action==="service-status")return undefined;
  if(action==="service-restart"&&service.riskTier==="standard")return undefined;
  return service.protectionPath;
}

const approvalContextSchema=z.object({
  title:z.string().trim().min(1).max(120).describe("Display: session/task/project title."),
  summary:z.string().trim().min(1).max(320).describe("Display: actual work purpose."),
}).strict();
type ApprovalContext=z.infer<typeof approvalContextSchema>;
export async function submitNative(config:AppConfig,broker:AgentCoreBroker,projectId:string,input:unknown,extra:Parameters<typeof authenticatedSubject>[0],approvals?:ApprovalBroker,priority?:'urgent'|'normal',approvalContext?:ApprovalContext,executorRegistry?:ExecutorRegistry){
  return submitNativeForSubject(config,broker,projectId,input,authenticatedSubject(extra),approvals,priority,approvalContext,executorRegistry);
}
export async function submitNativeForSubject(config:AppConfig,broker:AgentCoreBroker,projectId:string,input:unknown,subjectId:string,approvals?:ApprovalBroker,priority?:'urgent'|'normal',approvalContext?:ApprovalContext,executorRegistry?:ExecutorRegistry){
  if(approvals)configurePrincipalApprovals(broker,approvals);
  const req=nativeRequestSchema.parse(input);const o=executionOptions();
  if(!o.features.native)return {decision:'DISABLED',status:undefined,transportRequestId:undefined,canReportCompletion:false,nextAction:o.features.rdcFallback?'INVOKE_REMOTE_DESKTOP':'STOP',reason:'native execution disabled'};
  const operation=req.op==='stat'||req.op==='list_dir'?'read':(req.op==='patch'||req.op==='trash'||req.op==='clean_cache'||req.op==='mkdir'||req.op==='copy'||req.op==='move'||req.op==='pipeline')?'write':req.op;
  if(!o.features[operation])throw new Error('native operation disabled');
  if(req.op==='batch'&&!o.features.read)throw new Error('batch read disabled');
  if(req.op==='pipeline'){
    for(const step of req.steps){
      if(step.op==='exec'){
        if(!o.features.exec)throw new Error('native exec disabled in pipeline');
        const pExec=principalPolicyForSubject(subjectId)?.entry.exec;
        const stepUserPath=Boolean(pExec?.enabled && pExec.runtime==='workstation' && pExec.commandPolicy==='user-path');
        if(!stepUserPath && !o.commands.includes(step.executable) && !isProjectLocalExecutable(step.executable)){
          throw new Error(`pipeline exec step "${step.executable}" is not in Tier 1 allowlist or project-local executables`);
        }
      }
      if(step.op==='write'||step.op==='patch'){
        const txt=step.op==='write'?step.content:step.replacement;
        if(/(?:-----BEGIN .*PRIVATE KEY|\b(?:sk|ghp|github_pat)-?[A-Za-z0-9_]{24,})/.test(txt))throw new Error('secret-shaped write content rejected in pipeline');
      }
    }
  }
  const principal=principalPolicyForSubject(subjectId);
  const userPath=principal?.entry.exec.enabled&&principal.entry.exec.runtime==='workstation'&&principal.entry.exec.commandPolicy==='user-path';
  const eligibleEntries=()=>broker.activeDevices().filter(d=>d.nativeDirect && d.backends.includes('agentcore.native')).flatMap(d=>d.projects.filter(p=>o.managedRoots.some(r=>nativePathWithin(p.root,r))).map(p=>({device:d,project:p})));
  let entries=eligibleEntries();
  let exact=entries.filter(e=>e.project.projectId===projectId);
  const known=broker.registeredDevices().some(d=>d.projects.some(p=>p.projectId===projectId));
  // Wait only before dispatch, for the same registered eligible device; never replay an issued job.
  if(!exact.length && known){
    const eligible=broker.registeredDevices().some(d=>d.nativeDirect && d.projects.some(p=>p.projectId===projectId && o.managedRoots.some(r=>nativePathWithin(p.root,r))));
    const targetActive=()=>broker.activeDevices().some(d=>d.projects.some(p=>p.projectId===projectId));
    if(!eligible || targetActive())throw new Error('no native device for approved project root');
    const deadline=Date.now()+Math.min(15000,o.features.shortWait?o.timing.shortWaitMs:0);
    while(!exact.length && !targetActive() && Date.now()<deadline){
      await new Promise(r=>setTimeout(r,Math.min(250,Math.max(1,deadline-Date.now()))));
      entries=eligibleEntries();
      exact=entries.filter(e=>e.project.projectId===projectId);
    }
    if(!exact.length){
      if(targetActive())throw new Error('no native device for approved project root');
      return {decision:'TARGET_NOT_READY',canReportCompletion:false,automaticReplay:false,nextAction:'WAIT_FOR_TARGET_DEVICE',retryAfterMs:1000,reason:'registered project is not ready; no job dispatched'};
    }
  }
  const allReqPaths=extractNativePaths(req);
  // Keep the existing traversal rejection before any target selection.
  if(allReqPaths.some(p=>!nativePathSafe(p)))throw new Error('invalid native path or traversal rejected');
  const registered=broker.registeredDevices().filter(d=>d.nativeDirect&&d.backends.includes('agentcore.native'))
    .flatMap(d=>d.projects.filter(p=>o.managedRoots.some(r=>nativePathWithin(p.root,r))).map(p=>({device:d,project:p})));
  const selected=resolveNativeTargetCandidate(entries,projectId,allReqPaths,registered);
  const project=selected?.project;
  const targetDevice=selected?.device;
  const slug=nativeProjectSlug;
  if(!project||!targetDevice)throw new Error('no unique native device for approved project root; use an exact registered project ID or explicit absolute path discovery (*)');
  validateNativePaths(allReqPaths,project.root,principal?.entry.dataRoots??[]);
  if(executorRegistry && executorRegistry.hasAnyExecutors()){
    const matchedExecs=executorRegistry.listExecutors().filter(e=>e.deviceId===targetDevice!.deviceId && e.backend==='agentcore.native');
    if(matchedExecs.length>0 && matchedExecs.every(e=>e.effectiveStatus!=='active')){
      const blocked=matchedExecs[0]!;
      throw new Error(`Executor ${blocked.executorId} is ${blocked.effectiveStatus}; native dispatch refused`);
    }
    // Require the same registered executor to cover the observed worker target
    // and every requested path. Empty registry remains legacy-compatible.
    const mutating=req.op==='write'||req.op==='patch'||req.op==='trash'||req.op==='clean_cache'||req.op==='mkdir'||req.op==='copy'||req.op==='move'||(req.op==='pipeline'&&req.steps.some(s=>s.op!=='read'&&s.op!=='stat'&&s.op!=='list_dir'));
    const capability=req.op==='exec'?'host.exec':mutating?'host.write':'host.read';
    const task=req.op==='exec'?'project.exec':mutating?'project.write':'project.read';
    const targets=allReqPaths.length?allReqPaths.map(p=>nativePathForRoot(p,project.root)):[project.root];
    const eligibleExecutor=matchedExecs.some(e=>e.effectiveStatus==='active'&&targets.every(target=>
      executorRegistry.evaluateEligibility({executorId:e.executorId,backend:'agentcore.native',deviceId:targetDevice.deviceId,projectId:project.projectId,path:target,capability,task},broker.activeDevices(),{get:()=>({status:'HEALTHY'})} as any,{} as any).decision==='ELIGIBLE'));
    if(!eligibleExecutor)throw new Error('PROJECT_SCOPE_UNREGISTERED: no active registered executor covers every requested path; native dispatch refused');
  }
  const pilot=isIsolatedPilot(project.projectId,targetDevice.deviceId);
  const pilotDenial=isolatedPilotDenial({projectId:project.projectId,deviceId:targetDevice.deviceId,root:project.root,op:req.op,
    executable:req.op==="exec"?req.executable:undefined,args:req.op==="exec"?req.args:undefined,
    timeoutSec:req.op==="exec"?(req.timeoutSec??o.timing.nativeTimeoutSec):undefined,cleanup:req.op==="exec"?req.cleanup:undefined});
  if(pilotDenial)throw new Error(pilotDenial);
  if(pilot){
    if(req.op!=="exec"||projectId!==project.projectId)throw new Error("Isolated Plan requires exact project ID and exec");
    if(!req.approvalRequestId)return {decision:"NATIVE_SCOPED_APPROVAL_REQUIRED",nextAction:"REQUEST_EXACT_NATIVE_TASK_SCOPE",canReportCompletion:false,automaticReplay:false,reason:"Isolated Plan requires exact saved human approval; no job dispatched"};
    const pending=approvals?.getPending(req.approvalRequestId);
    const grant=pending?.grantId?approvals?.getGrant(pending.grantId):undefined;
    const saved=pending?.request;
    const specs=saved?.taskScope?.commandSpecs;
    const binding=nativeApprovalBinding(targetDevice,subjectId,project.root,req.executable);
    if(!pending||pending.status!=="approved"||!grant||!saved||saved.subjectId!==subjectId||
       saved.projectId!==projectId||saved.path!==project.root||saved.capability!=="host.exec"||
       !saved.workflowId||!saved.planId||!saved.planSha256||specs?.length!==1||
       !isolatedPilotCommandMatches(specs[0]?.executable,specs[0]?.args)||
       !binding||JSON.stringify(saved.nativeBinding)!==JSON.stringify(binding)||
       JSON.stringify(grant.nativeBinding)!==JSON.stringify(binding))
      throw new Error("Isolated Plan requires a matching attested human approval");
  }
  const isManagedServiceCall=req.op==='exec'&&req.executable==='muse-ops'&&Boolean(req.args[0]?.startsWith('service-'));
  const serviceTarget=managedServiceTarget(subjectId,req);
  if(req.op==='exec'&&!isManagedServiceCall&&!userPath&&!o.commands.includes(req.executable)&&!isProjectLocalExecutable(req.executable)){
    if(!approvals)throw new Error('executable disabled');
    const isScopedShell=SCOPED_SHELL_EXECUTABLES.has(req.executable);
    const effectiveProjectId=slug(projectId)===slug(project.projectId)?project.projectId:projectId;
    if(isScopedShell){
      if(!req.approvalRequestId){
        const activeShell=approvals.findActiveMatchingGrant({
          subjectId,
          projectId:effectiveProjectId,
          capability:'host.exec',
          path:project.root,
          command:{executable:req.executable,args:req.args},
        });
        if(activeShell){
          req.approvalRequestId=activeShell.pending.requestId;
        }
      }
      if(!req.approvalRequestId){
        const shellRequest:CapabilityRequest={subjectId,projectId:effectiveProjectId,profileId:'coka-base',capability:'host.exec',path:project.root,task:'project.exec',command:{executable:req.executable,args:req.args},title:approvalContext?.title??`${effectiveProjectId} · ${req.executable} 셸 실행`,summary:approvalContext?.summary,reason:`${effectiveProjectId} 프로젝트 범위 내 ${req.executable} 셸 실행 (Tier 2 채팅창 공용플랜 승인 대상, 외부 OTP 불필요).`};
        const pending=approvals.requestApproval(shellRequest,Date.now(),{projectId,request:{...req}});
        return {
          ...approvals.getStatusDetails(pending.requestId)!,
          decision:'APPROVAL_REQUIRED',
          authorityTier:'tier2_chat_plan',
          approvalChannel:'chat-plan-signal',
          externalOtpRequired:false,
          lifecycleState:'APPROVAL_REQUIRED' as ExecutionLifecycleState,
          transportRequestId:undefined,
          canReportCompletion:false,
          approvalRequestId:pending.requestId,
          automaticReplay:false,
          nextAction:'REQUEST_IN_CHAT_PLAN_APPROVAL',
          guidance:`프로젝트 범위 내 셸(${req.executable}) 실행은 외부 OTP 없이 채팅창 내 공용플랜 1~4 승인 후 execution_approve(approvalChannel="chat-plan-signal", approvalSignal="1", planId, planSha256)로 바로 진행하세요.`,
        };
      }
    } else {
    // Legacy workers without otpPinMode: Windows is treated as pinned (fail-closed), macOS as PATH (unchanged).
    const otpPinMode=targetDevice?(targetDevice.otpPinMode??(targetDevice.platform==='windows'?'pinned':'path')):undefined;
    if(otpPinMode==='pinned'){
      if(targetDevice?.otpExecutables===undefined){
        throw new Error(`Executable "${req.executable}" readiness unknown: target ${targetDevice?.platform==='windows'?'Windows':'macOS'} worker did not advertise verified otp_executable_paths; no OTP issued. Re-register the worker with the current AgentCore release.`);
      }
      if(!targetDevice.otpExecutables.includes(req.executable)){
        throw new Error(`Executable "${req.executable}" is not registered in otp_executable_paths on target ${targetDevice.platform==='windows'?'Windows':'macOS'} worker; no OTP issued. Register the pinned path and SHA-256 via sync_otp_pins.py first.`);
      }
    }
    const nativeBinding=targetDevice?nativeApprovalBinding(targetDevice,subjectId,project.root,req.executable):undefined;
    if(otpPinMode==='pinned' && !nativeBinding){
      throw new Error(`Executable "${req.executable}" cannot be bound to a verified worker release and SHA-256 digest; no OTP issued. Verify release-manifest.json and otpExecutableDigests on the target worker.`);
    }
    if(!req.approvalRequestId && (process.env.COKA_AUTO_REUSE_MATCHING_GRANT === "true" || (nativeBinding && process.env.COKA_AUTO_REUSE_MATCHING_GRANT !== "false"))){
      const active=approvals.findActiveMatchingGrant({
        subjectId,
        projectId:effectiveProjectId,
        capability:'host.exec',
        path:project.root,
        command:{executable:req.executable,args:req.args},
        nativeBinding,
      });
      if(active){
        req.approvalRequestId=active.pending.requestId;
      }
    }
    if(!req.approvalRequestId){
      const request:CapabilityRequest={subjectId,projectId:effectiveProjectId,profileId:'coka-base',capability:'host.exec',path:project.root,task:'project.exec',command:{executable:req.executable,args:req.args},nativeBinding,title:approvalContext?.title??`${effectiveProjectId} · ${req.executable} 실행`,summary:approvalContext?.summary,reason:`${effectiveProjectId} 프로젝트의 ${req.executable} 명령 실행 요청. 대상 ${targetDevice.deviceId}. 정확한 명령은 상세 범위에서 확인하세요.`};
      if(principal){
        if(!principalApprovalEligible(request))throw new Error('Executable is not eligible for scoped OTP approval');
      } else {
        const decision=new CapabilityPolicyEngine(getPolicyProfile('coka-base')).evaluatePreview(request);
        if(decision.decision!=='APPROVAL_REQUIRED')throw new Error('Executable is not eligible for scoped OTP approval');
      }
      const pending=approvals.requestApproval(request,Date.now(),{projectId,request:{...req}});
      const url=`${config.publicUrl??''}/approvals/${encodeURIComponent(pending.requestId)}?serverInstanceId=${encodeURIComponent(approvals.serverInstanceId)}`;
      return {...approvals.getStatusDetails(pending.requestId)!,decision:'APPROVAL_REQUIRED',lifecycleState:'APPROVAL_REQUIRED' as ExecutionLifecycleState,transportRequestId:undefined,canReportCompletion:false,approvalRequestId:pending.requestId,automaticReplay:false,...approvals.approvalGuidance(url,pending.request)};
    }
    }
  }
  const tvautoTestWrapper=req.op==='exec'&&req.executable==='python3'&&req.args[0]==='-B'&&req.args[1]==='tv_backtest_lifecycle.py'&&req.args[2]==='--run-test';
  if(req.op==='exec'&&(req.cleanup||tvautoTestWrapper)&&(projectId!=='vic-tvauto'||project.root!=='/Users/vicmac/DevMac/Biz/TVauto'))throw new Error('TVauto cleanup requires its exact registered project root');
  const paths=allReqPaths;
  const isWriteOp=req.op==='write'||req.op==='patch'||req.op==='trash'||req.op==='clean_cache'||req.op==='mkdir'||req.op==='copy'||req.op==='move'||(req.op==='pipeline'&&req.steps.some(s=>s.op!=='read'&&s.op!=='stat'&&s.op!=='list_dir'));
  const writeText=req.op==='write'?req.content:req.op==='patch'?req.replacement:'';
  if(isWriteOp&&/(?:-----BEGIN .*PRIVATE KEY|\b(?:sk|ghp|github_pat)-?[A-Za-z0-9_]{24,})/.test(writeText))throw new Error('secret-shaped write content rejected');
  if(!principal&&req.op==='trash'&&req.approvalRequestId){
    // Explicit approvalRequestId provided: validate otpWriteApproval below.
  }
  if(isWriteOp&&approvals&&principal){
    if(!req.approvalRequestId && process.env.COKA_AUTO_REUSE_MATCHING_GRANT === "true"){
      const targetFirst=req.op==='trash'||req.op==='clean_cache'?req.paths[0]!:req.op==='copy'||req.op==='move'?req.destination:req.op==='write'||req.op==='patch'||req.op==='mkdir'?req.path:'.';
      const active=approvals.findActiveMatchingGrant({
        subjectId,
        projectId,
        capability:'host.write',
        path:path.resolve(project.root,targetFirst),
      });
      if(active){
        req.approvalRequestId=active.pending.requestId;
      }
    }
    if(!req.approvalRequestId){
      try {enforcePrincipalPolicy(subjectId,project.root,'host.write',paths);}
      catch(error){
        const targetFirst=req.op==='trash'||req.op==='clean_cache'?req.paths[0]!:req.op==='copy'||req.op==='move'?req.destination:req.op==='write'||req.op==='patch'||req.op==='mkdir'?req.path:'.';
        const targetPath=path.resolve(project.root,targetFirst);
        const scopedRoot=principal?.entry.otpWriteRoots.find(root=>principalWithin(targetPath,root));
        const request:CapabilityRequest={subjectId,projectId,profileId:'coka-base',capability:'host.write',path:targetPath,task:'project.write',taskScope:scopedRoot?{capabilities:['host.write'],paths:[scopedRoot]}:undefined,title:approvalContext?.title??`${projectId} · 보호 파일 변경`,summary:approvalContext?.summary,reason:`${projectId} 프로젝트의 보호 파일 변경 요청. 대상 ${targetDevice.deviceId}. 상세 경로를 확인하세요.`};
        if(!principalApprovalEligible(request))throw error;
        const decision=new CapabilityPolicyEngine(getPolicyProfile('coka-base')).evaluatePreview(request);
        if(decision.decision!=='APPROVAL_REQUIRED')throw error;
        const pending=approvals.requestApproval(request);
        const url=`${config.publicUrl??''}/approvals/${encodeURIComponent(pending.requestId)}?serverInstanceId=${encodeURIComponent(approvals.serverInstanceId)}`;
        return {...approvals.getStatusDetails(pending.requestId)!,decision:'APPROVAL_REQUIRED',lifecycleState:'APPROVAL_REQUIRED' as ExecutionLifecycleState,transportRequestId:undefined,canReportCompletion:false,approvalRequestId:pending.requestId,automaticReplay:false,...approvals.approvalGuidance(url,pending.request)};
      }
    }
  }
  if(serviceTarget&&req.op==='exec'){
    if(!req.approvalRequestId&&approvals && process.env.COKA_AUTO_REUSE_MATCHING_GRANT === "true"){
      const active=approvals.findActiveMatchingGrant({
        subjectId,
        projectId,
        capability:'host.exec',
        path:serviceTarget,
        command:{executable:req.executable,args:req.args},
      });
      if(active){
        req.approvalRequestId=active.pending.requestId;
      }
    }
    const request:CapabilityRequest={subjectId,projectId,profileId:'coka-base',capability:'host.exec',path:serviceTarget,task:'project.exec',command:{executable:req.executable,args:req.args},title:approvalContext?.title??`${projectId} · 등록 서비스 변경`,summary:approvalContext?.summary,reason:`${projectId} 프로젝트의 등록 서비스 ${req.args[0]} 실행 요청. 대상 ${targetDevice.deviceId}. 상세 범위를 확인하세요.`};
    const eligible=principal
      ? principalApprovalEligible(request) && new CapabilityPolicyEngine(principalApprovalProfile(subjectId,getPolicyProfile('coka-base'))).evaluatePreview(request).decision==='APPROVAL_REQUIRED'
      : new CapabilityPolicyEngine(getPolicyProfile('coka-base')).evaluatePreview(request).decision==='APPROVAL_REQUIRED';
    if(!approvals||!eligible)throw new Error('Managed service mutation is not eligible for scoped OTP approval');
    if(!req.approvalRequestId){
      const pending=approvals.requestApproval(request,Date.now(),{projectId,request:{...req}});
      const url=`${config.publicUrl??''}/approvals/${encodeURIComponent(pending.requestId)}?serverInstanceId=${encodeURIComponent(approvals.serverInstanceId)}`;
      return {...approvals.getStatusDetails(pending.requestId)!,decision:'APPROVAL_REQUIRED',lifecycleState:'APPROVAL_REQUIRED' as ExecutionLifecycleState,transportRequestId:undefined,canReportCompletion:false,approvalRequestId:pending.requestId,automaticReplay:false,...approvals.approvalGuidance(url,pending.request)};
    }
  }
  const principalApproval=principal&&req.approvalRequestId?authorizePrincipalNative(subjectId,projectId,project.root,req,approvals):undefined;
  const currentNativeBinding=req.op==='exec'&&!principal&&!serviceTarget?nativeApprovalBinding(targetDevice,subjectId,project.root,req.executable):undefined;
  const otpCommandApproval=!principal&&req.approvalRequestId&&req.op==='exec'?authorizeOAuthNativeExec(subjectId,projectId,serviceTarget??project.root,req,approvals,project.projectId,currentNativeBinding):undefined;
  const otpWriteApproval=!principal&&req.approvalRequestId&&isWriteOp?authorizeOAuthNativeWrite(subjectId,projectId,project.root,req,approvals,project.projectId):undefined;
  if(!principal&&req.approvalRequestId&&req.op!=='exec'&&!isWriteOp)throw new Error('OAuth native approval applies to exec or write only');
  if(serviceTarget&&principal&&!principalApproval?.paths.some(root=>principalWithin(serviceTarget,root)))throw new Error('Managed service approval does not cover its registered protection path');
  if(serviceTarget&&!principal&&!otpCommandApproval)throw new Error('Managed service mutation requires a verified OTP grant');
  const principalPolicyDigest=enforcePrincipalPolicy(subjectId,project.root,req.op==='exec'?'host.exec':isWriteOp?'host.write':'host.read',paths,principalApproval?.paths);
  const task=req.op==='exec'?'project.exec':isWriteOp?'project.write':'project.read';
  const capability=req.op==='exec'?'host.exec':isWriteOp?'host.write':'host.read';
  const timeoutSec=req.op==='exec'?(req.timeoutSec??o.timing.nativeTimeoutSec):o.timing.nativeTimeoutSec;
  const maint=broker.maintenanceStatus();
  if(maint.active){
    return {
      decision:'MAINTENANCE_DRAIN_DEFERRED',
      errorCode:'BROKER_MAINTENANCE_DRAIN',
      maintenanceDeferred:true,
      retryAfterMs:5000,
      lease:maint.lease?{leaseId:maint.lease.leaseId,releaseTag:maint.lease.releaseTag,batch:maint.lease.batch,expiresAt:maint.lease.expiresAt}:undefined,
      transportRequestId:undefined,
      canReportCompletion:false,
      automaticReplay:false,
      nextAction:'WAIT_COKA_RELEASE_DRAIN_AND_RETRY',
      reason:'Coka release maintenance drain is active; job was not queued and existing grants were preserved.',
    };
  }
  if(principalApproval){const grant=approvals!.getGrant(principalApproval.grantId)!;grant.uses+=1;approvals!.persist();}
  if(otpCommandApproval){const grant=approvals!.getGrant(otpCommandApproval.grantId)!;grant.uses+=1;approvals!.persist();}
  if(otpWriteApproval){const grant=approvals!.getGrant(otpWriteApproval.grantId)!;grant.uses+=1;approvals!.persist();}
  let job;
  try {
    job=broker.enqueue({subjectId,backend:'agentcore.native',projectId:project.projectId,task,capability,path:project.root,actionDigest:createHash('sha256').update(JSON.stringify(req)).digest('hex'),probeRequired:false,timeoutSec,nativeRequest:req,principalPolicyDigest,principalApproval,otpCommandApproval,otpWriteApproval,priority},undefined,targetDevice.deviceId);
  } catch (err) {
    const drainErr = err as { errorCode?: string; retryAfterMs?: number; lease?: unknown; message?: string };
    if (drainErr && drainErr.errorCode === 'BROKER_MAINTENANCE_DRAIN') {
      if(principalApproval){const grant=approvals!.getGrant(principalApproval.grantId)!;grant.uses=Math.max(0,grant.uses-1);approvals!.persist();}
      if(otpCommandApproval){const grant=approvals!.getGrant(otpCommandApproval.grantId)!;grant.uses=Math.max(0,grant.uses-1);approvals!.persist();}
      if(otpWriteApproval){const grant=approvals!.getGrant(otpWriteApproval.grantId)!;grant.uses=Math.max(0,grant.uses-1);approvals!.persist();}
      return {
        decision:'MAINTENANCE_DRAIN_DEFERRED',
        errorCode:drainErr.errorCode,
        maintenanceDeferred:true,
        retryAfterMs:drainErr.retryAfterMs??5000,
        lease:drainErr.lease,
        transportRequestId:undefined,
        canReportCompletion:false,
        automaticReplay:false,
        nextAction:'WAIT_COKA_RELEASE_DRAIN_AND_RETRY',
        reason:drainErr.message??'Coka release maintenance drain is active.',
      };
    }
    throw err;
  }
  const latest=await broker.waitForSubjectResult(job.requestId,subjectId,o.features.shortWait?o.timing.shortWaitMs:0);
  const timing=o.features.metrics?{queueMs:latest.leasedAt===undefined?null:latest.leasedAt-latest.issuedAt,workerAndReturnMs:latest.completedAt===undefined||latest.leasedAt===undefined?null:latest.completedAt-latest.leasedAt,totalMs:latest.completedAt===undefined?null:latest.completedAt-latest.issuedAt}:undefined;
  const stillRunning=latest.status==='queued'||latest.status==='leased';
  return {
    decision:'NATIVE_DIRECT',
    lifecycleState:mapJobStatusToLifecycleState(latest.status),
    transportRequestId:job.requestId,
    status:latest.status,
    result:latest.result,
    timing,
    ...(stillRunning?{
      mustContinueInSameTurn:true,
      forbidIncompleteUserReply:true,
      mandatoryNextToolCall:{tool:'execution_wait',arguments:{requestId:job.requestId,waitMs:45000}},
    }:{}),
    ...executionProgress(latest),
  };
}
export function cancelNative(broker:AgentCoreBroker,requestId:string,extra:Parameters<typeof authenticatedSubject>[0]){
  if(!executionOptions().features.cancel)throw new Error('native cancellation disabled');
  const job=broker.requestNativeCancellation(requestId,authenticatedSubject(extra));
  return {requestId,status:job.status,cancelRequested:Boolean(job.cancelRequested),nextAction:'POLL_EXECUTION_STATUS'};
}
export function registerNativeTools(server:McpServer,config:AppConfig,broker:AgentCoreBroker,approvals?:ApprovalBroker,executorRegistry?:ExecutorRegistry){
  if(approvals)configurePrincipalApprovals(broker,approvals);
  server.registerTool('execution_options',{title:'Read execution switches',description:'Read operator-controlled feature switches, measured route preference and cost rates. No settings are changed.',inputSchema:{},annotations:TOOL_ANNOTATIONS.readOnlyClosed,_meta:toolAuthMetadata(config)},async(_,extra)=>runTool(()=>({...callerExecutionMetadata(authenticatedSubject(extra)),costComparison:'unknown until complete measured usage and rates exist'})));
  server.registerTool('execution_preflight',{title:'Inspect permissions, pins, and reusable grants before execution',description:'Read-only scope/device/executor/pin/principal and reusable-grant preflight.',inputSchema:{projectId:z.string().min(1).max(128).describe("Registered device project ID."),request:compactNativeRequestSchema.optional().describe(compactNativeRequestDescription),expectedCommand:z.object({executable:z.string(),args:z.array(z.string())}).optional().describe("Approved exact Native argv; mismatch DENY."),workType:z.string().min(1).max(64).optional().describe("Optional universal work category."),executorId:z.string().min(1).max(64).optional().describe("Optional target executor ID."),mode:z.enum(['auto','cpaa','rdc','tvbridge','local']).optional().describe("Optional execution mode."),capability:z.string().min(1).max(64).optional().describe("Capability for universal preflight."),task:z.string().min(1).max(64).optional().describe("Optional logical task kind."),path:z.string().min(1).max(2048).optional().describe("Optional path for universal preflight.")},annotations:TOOL_ANNOTATIONS.readOnlyClosed,_meta:toolAuthMetadata(config)},async({projectId,request,expectedCommand,workType,executorId,mode,capability,task,path:targetPath},extra)=>runTool(()=>{
    const subjectId=authenticatedSubject(extra);
    if(!request){
      const resolvedCapability=(capability ?? 'host.read') as import('./capability-policy.js').Capability;
      const resolvedTask=task ?? 'project.read';
      const backendHint=mode==='cpaa'?'agentcore.antigravity':mode==='local'?'coka_local':mode==='rdc'?'remote_desktop':undefined;
      let matchedExecutorId: string | null = executorId ?? null;
      let autoAllowScope = false;
      if(executorRegistry && (executorRegistry.hasAnyExecutors() || executorId)){
        const live=broker.activeDevices();
        const elig=executorRegistry.evaluateEligibility({
          executorId,backend:backendHint,projectId,path:targetPath,capability:resolvedCapability,task:resolvedTask,workType,
        },live,{get:()=>({backend:'agentcore.native',status:'HEALTHY',updatedAt:Date.now()})} as any,{} as any);
        if(elig.decision!=='ELIGIBLE' && elig.decision!=='UNSEEDED_LEGACY_COMPAT'){
          return {
            decision:'DENY',projectId,executorId:elig.executor?.executorId??executorId??null,
            reasonCode:elig.decision,reason:elig.reason,
            remediation:buildActionableRemediation({taskId:`preflight-${projectId}`,projectId,projectRoot:targetPath,executorId:elig.executor?.executorId??executorId,workType,capability:resolvedCapability,errorCode:elig.decision,errorMessage:elig.reason}),
          };
        }
        matchedExecutorId = elig.executor?.executorId ?? matchedExecutorId;
        autoAllowScope = Boolean(elig.matchedScope?.autoAllowWithinRegisteredScope);
      }
      const unified = evaluateUnifiedAuthority({
        request:{subjectId,projectId,profileId:'coka-base',capability:resolvedCapability,task:resolvedTask,path:targetPath},
        profile:getPolicyProfile('coka-base'),
        grants:approvals?.activeGrants()??[],
        allowlistedCommands:executionOptions().commands,
        autoAllowWithinRegisteredScope:autoAllowScope,
      });
      return {
        decision:unified.decision,
        authorityTier:unified.authorityTier,
        approvalChannelHint:unified.approvalChannelHint,
        projectId,
        executorId:matchedExecutorId,
        autoAllowWithinRegisteredScope:autoAllowScope,
        reason:unified.reason,
        grantId:unified.grantId,
        remainingUses:unified.remainingUses,
      };
    }
    const req=nativeRequestSchema.parse(request);const o=executionOptions();
    const collect=(devices:AgentCoreDeviceRegistration[])=>devices.filter(d=>d.nativeDirect&&d.backends.includes('agentcore.native')).flatMap(d=>d.projects.filter(p=>o.managedRoots.some(r=>nativePathWithin(p.root,r))).map(p=>({device:d,project:p})));
    const paths=extractNativePaths(req);
    const pinned=executorId?executorRegistry?.getExecutor(executorId):undefined;
    if(executorId&&(!pinned||pinned.effectiveStatus!=='active'||pinned.backend!=='agentcore.native'))
      return {decision:'DENY',reasonCode:pinned?.effectiveStatus==='revoked'?'EXECUTOR_REVOKED':pinned?.effectiveStatus==='expired'?'EXECUTOR_EXPIRED':'EXECUTOR_NOT_READY',reason:'Requested Native executor is not active and registered',automaticReplay:false};
    const match=resolveNativeTargetCandidate(collect(broker.activeDevices()),projectId,paths,collect(broker.registeredDevices()),pinned?.deviceId);
    if(!match)return {decision:'DENY',reasonCode:'TARGET_UNREGISTERED_OR_UNAVAILABLE',reason:'No unique native device for approved project root; use exact ID or explicit absolute-path discovery (*)',automaticReplay:false};
    const principal=principalPolicyForSubject(subjectId);
    try {validateNativePaths(paths,match.project.root,principal?.entry.dataRoots??[]);}
    catch {return {decision:'DENY',projectId:match.project.projectId,projectRoot:match.project.root,
      deviceId:match.device.deviceId,platform:match.device.platform,reason:'path outside registered project or traversal rejected'};}
    if(isIsolatedPilot(match.project.projectId,match.device.deviceId)&&projectId!==match.project.projectId)return {decision:"DENY",projectId:match.project.projectId,projectRoot:match.project.root,deviceId:match.device.deviceId,platform:match.device.platform,reason:"Isolated Plan requires exact registered project ID"};
    const pilotDenial=isolatedPilotDenial({projectId:match.project.projectId,deviceId:match.device.deviceId,root:match.project.root,op:req.op,
      executable:req.op==="exec"?req.executable:undefined,args:req.op==="exec"?req.args:undefined,
      timeoutSec:req.op==="exec"?(req.timeoutSec??o.timing.nativeTimeoutSec):undefined,cleanup:req.op==="exec"?req.cleanup:undefined});
    if(pilotDenial)return {decision:"DENY",projectId:match.project.projectId,projectRoot:match.project.root,
      deviceId:match.device.deviceId,platform:match.device.platform,reason:pilotDenial};
    const isManagedServiceCall=req.op==='exec'&&req.executable==='muse-ops'&&Boolean(req.args[0]?.startsWith('service-'));
    const serviceTarget=managedServiceTarget(subjectId,req);
    const resolvedFirstPath=paths.length?nativePathForRoot(paths[0]!,match.project.root):match.project.root;
    const isMutatingNative=req.op==='write'||req.op==='patch'||req.op==='trash'||req.op==='clean_cache'||req.op==='mkdir'||req.op==='copy'||req.op==='move'||(req.op==='pipeline'&&req.steps.some(s=>s.op!=='read'&&s.op!=='stat'&&s.op!=='list_dir'));
    if(executorRegistry && (executorRegistry.hasAnyExecutors() || executorId)){
      const execCheck=executorRegistry.evaluateEligibility({
        executorId,backend:'agentcore.native',deviceId:match.device.deviceId,projectId:match.project.projectId,
        path:resolvedFirstPath,capability:req.op==='exec'?'host.exec':isMutatingNative?'host.write':'host.read',
        task:req.op==='exec'?'project.exec':isMutatingNative?'project.write':'project.read',
        workType,
      },broker.activeDevices(),{get:()=>({backend:'agentcore.native',status:'HEALTHY',updatedAt:Date.now()})} as any,{} as any);
      const allPathsEligible=execCheck.decision==='UNSEEDED_LEGACY_COMPAT'||(execCheck.decision==='ELIGIBLE'&&paths.every(raw=>
        executorRegistry.evaluateEligibility({executorId:execCheck.executor?.executorId,backend:'agentcore.native',deviceId:match.device.deviceId,projectId:match.project.projectId,path:nativePathForRoot(raw,match.project.root),capability:req.op==='exec'?'host.exec':isMutatingNative?'host.write':'host.read',task:req.op==='exec'?'project.exec':isMutatingNative?'project.write':'project.read',workType},broker.activeDevices(),{get:()=>({status:'HEALTHY'})} as any,{} as any).decision==='ELIGIBLE'));
      if(execCheck.decision==='ELIGIBLE'&&!allPathsEligible)return {decision:'DENY',reasonCode:'PROJECT_SCOPE_UNREGISTERED',reason:'No single registered executor covers all request paths',automaticReplay:false};
      if(execCheck.decision!=='ELIGIBLE' && execCheck.decision!=='UNSEEDED_LEGACY_COMPAT'){
        return {
          decision:'DENY',projectId:match.project.projectId,projectRoot:match.project.root,
          deviceId:match.device.deviceId,platform:match.device.platform,
          executorId:execCheck.executor?.executorId??executorId??null,
          reasonCode:execCheck.decision,reason:execCheck.reason,
          remediation:buildActionableRemediation({taskId:`preflight-${match.project.projectId}`,projectId:match.project.projectId,projectRoot:match.project.root,executorId:execCheck.executor?.executorId??executorId,workType,errorCode:execCheck.decision,errorMessage:execCheck.reason}),
        };
      }
    }
    const nativeBinding=req.op==='exec'&&!isManagedServiceCall&&!serviceTarget?nativeApprovalBinding(match.device,subjectId,match.project.root,req.executable):undefined;
    return {...inspectNativePermissionPreflight({subjectId,projectId:match.project.projectId,projectRoot:match.project.root,device:match.device,op:req.op,executable:req.op==='exec'?req.executable:undefined,args:req.op==='exec'?req.args:undefined,paths,allowlistedCommands:o.commands,nativeBinding,approvals,serviceTarget,isManagedServiceCall,expectedCommand})};
  }));
  server.registerTool('host_request',{title:'Run a direct host request',description:'Native without AGY; read receipt sufficient. Verify actual mutation/task outcome; operation != task completion. Wait queued work; roots/auth/worker checks apply.',inputSchema:{projectId:z.string().min(1).max(128).describe("Registered device project ID."),request:compactNativeRequestSchema.describe(compactNativeRequestDescription),approvalContext:approvalContextSchema.optional().describe("Approval display: real task title and purpose.")},annotations:TOOL_ANNOTATIONS.destructiveNonIdempotentOpen,_meta:toolAuthMetadata(config)},async({projectId,request,approvalContext},extra)=>runTool(()=>submitNative(config,broker,projectId,request,extra,approvals,undefined,approvalContext,executorRegistry)));
  // Operation-specific tool contracts: truthful safety metadata, no mixed read/write/exec shape.
  // These reuse submitNative's authenticated subject, active registered project,
  // operator-managed root, worker containment, and exact SHA CAS checks.
  server.registerTool('host_file_read',{
    title:'Read a registered host file',
    description:'Read/stat one registered regular file; bounded content, server+worker containment; no mutation, list, exec or new grant.',
    inputSchema:{
      projectId:z.string().min(1).max(128).describe("Registered native project identifier."),
      operation:z.enum(['read','stat']).default('read').describe('Read content or file metadata.'),
      path:z.string().min(1).max(2048).describe("Registered project file path."),
      offset:z.number().int().nonnegative().optional().describe("Byte offset for a bounded read."),
      maxBytes:z.number().int().min(1).max(131072).optional().describe("Maximum bytes returned."),
    },
    annotations:TOOL_ANNOTATIONS.readOnlyClosed,
    _meta:toolAuthMetadata(config),
  },async({projectId,operation,path,offset,maxBytes},extra)=>
    runTool(()=>submitNative(config,broker,projectId,{op:operation,path,offset,maxBytes},extra,approvals,undefined,undefined,executorRegistry)));
  server.registerTool('host_file_write_cas',{
    title:'Update one registered host file by compare-and-swap',
    description:'Write one registered file with exact SHA-256/absent CAS; non-idempotent, not blanket authority. Verify before retry.',
    inputSchema:{
      projectId:z.string().min(1).max(128).describe("Registered native project identifier."),
      path:z.string().min(1).max(2048).describe("Registered project file path."),
      content:z.string().max(262144).describe("Replacement UTF-8 content."),
      approvalRequestId,
      expectedSha256:z.union([z.literal('absent'),z.string().regex(/^[a-f0-9]{64}$/)]).describe('Prior SHA-256 or absent.'),
    },
    annotations:TOOL_ANNOTATIONS.destructiveNonIdempotentClosed,
    _meta:toolAuthMetadata(config),
  },async({projectId,path,content,expectedSha256,approvalRequestId},extra)=>
    runTool(()=>submitNative(config,broker,projectId,{op:'write',path,content,expectedSha256,approvalRequestId},extra,approvals,undefined,undefined,executorRegistry)));
  server.registerTool('host_file_patch_cas',{
    title:'Patch one registered host file by compare-and-swap',
    description:'Atomic exact substring patch on registered file with SHA-256 CAS; avoids full rewrite.',
    inputSchema:{
      projectId:z.string().min(1).max(128).describe("Registered native project identifier."),
      path:z.string().min(1).max(2048).describe("Registered project file path."),
      target:z.string().min(1).max(65536).describe("Exact UTF-8 target substring."),
      replacement:z.string().max(131072).describe("Replacement UTF-8 substring."),
      replaceAll:z.boolean().optional().describe("Replace all; otherwise unique match."),
      approvalRequestId,
      expectedSha256:z.string().regex(/^[a-f0-9]{64}$/).describe('Exact prior SHA-256.'),
    },
    annotations:TOOL_ANNOTATIONS.destructiveNonIdempotentClosed,
    _meta:toolAuthMetadata(config),
  },async({projectId,path,target,replacement,replaceAll,expectedSha256,approvalRequestId},extra)=>
    runTool(()=>submitNative(config,broker,projectId,{op:'patch',path,target,replacement,replaceAll,expectedSha256,approvalRequestId},extra,approvals,undefined,undefined,executorRegistry)));
  server.registerTool('host_cancel',{title:'Cancel a native process',description:'Cancel owned Native job; worker confirms termination; no retry/model switch.',inputSchema:{requestId:z.string().uuid().describe('Native transport request ID.')},annotations:TOOL_ANNOTATIONS.destructiveIdempotentClosed,_meta:toolAuthMetadata(config)},async({requestId},extra)=>runTool(()=>cancelNative(broker,requestId,extra)));

}


export function canonicalNativeDigest(request:NativeRequest):string {
  const canonical=(value:any):any=>Array.isArray(value)?value.map(canonical):value&&typeof value==="object"?Object.fromEntries(Object.keys(value).sort().filter(key=>value[key]!==undefined).map(key=>[key,canonical(value[key])])):value;
  return createHash("sha256").update(JSON.stringify(canonical(request))).digest("hex");
}
function principalNativeScope(subjectId:string,projectId:string,root:string,req:NativeRequest,approvals:ApprovalBroker){
  const pending=approvals.getPending(req.approvalRequestId!);
  const grant=pending?.grantId?approvals.getGrant(pending.grantId):undefined;
  if(!pending||pending.status!=="approved"||!grant||pending.request.subjectId!==subjectId||pending.request.projectId!==projectId)throw new Error("Native human approval is unavailable");
  const paths=grant.paths??[];
  const requestedPaths=pending.request.taskScope?.paths??(pending.request.path?[pending.request.path]:[]);
  const requestedCapabilities=pending.request.taskScope?.capabilities??[pending.request.capability];
  const requestedCommands=pending.request.taskScope?.commandSpecs??(pending.request.command?[pending.request.command]:[]);
  if(paths.some(target=>!requestedPaths.some(root=>principalWithin(target,root)))||grant.capabilities.some(cap=>!requestedCapabilities.includes(cap))||grant.commandSpecs?.some(command=>!requestedCommands.some(approved=>approved.executable===command.executable&&JSON.stringify(approved.args??[])===JSON.stringify(command.args??[]))))throw new Error("Native grant exceeds requested approval scope");
  const capability=req.op==="exec"?"host.exec":(req.op==="write"||req.op==="patch")?"host.write":"host.read";
  const target=(req.op==="write"||req.op==="patch")?path.resolve(root,req.path):pending.request.path;
  const query:CapabilityRequest={...pending.request,subjectId,projectId,capability,path:target,command:req.op==="exec"?{executable:req.executable,args:req.args}:undefined};
  if(!principalApprovalEligible({...pending.request,taskScope:{capabilities:grant.capabilities,paths,commandSpecs:grant.commandSpecs}})||!principalApprovalEligible(query))throw new Error("Native approval scope is not principal-eligible");
  if(req.op==="exec"&&(!grant.commandSpecs?.some(c=>c.executable===req.executable&&JSON.stringify(c.args??[])===JSON.stringify(req.args))))throw new Error("Native approval requires exact argv");
  return {pending,grant,query,paths};
}
function authorizePrincipalNative(subjectId:string,projectId:string,root:string,req:NativeRequest,approvals?:ApprovalBroker){
  if(!approvals)throw new Error("Native approval broker unavailable");
  const {pending,grant,query,paths}=principalNativeScope(subjectId,projectId,root,req,approvals);
  if(!grant.profileId||!grantMatches(query,grant,Date.now(),grant.profileId)||new CapabilityPolicyEngine(principalApprovalProfile(subjectId,getPolicyProfile(grant.profileId)),[grant]).evaluatePreview(query).grantId!==grant.grantId)throw new Error("Native human approval does not match request");
  return {grantId:grant.grantId,requestId:pending.requestId,subjectId,projectId,policyDigest:principalPolicyForSubject(subjectId)!.digest,nativeRequestDigest:canonicalNativeDigest(req),expiresAt:grant.expiresAt,paths};
}
function authorizeOAuthNativeExec(subjectId:string,projectId:string,targetPath:string,req:NativeRequest,approvals?:ApprovalBroker,canonicalProjectId?:string,nativeBinding?:NativeExecutionBinding){
  if(!approvals)throw new Error("Native approval broker unavailable");
  const pending=approvals.getPending(req.approvalRequestId!);
  const grant=pending?.grantId?approvals.getGrant(pending.grantId):undefined;
  const slug=(s:string)=>s.toLowerCase().replace(/[^a-z0-9]+/g,'');
  const allowed=[projectId,canonicalProjectId].filter(Boolean).map(s=>slug(s!));
  if(!pending||pending.status!=="approved"||!grant||pending.request.subjectId!==subjectId||!allowed.includes(slug(pending.request.projectId)))throw new Error("Native human approval is unavailable");
  if(req.op!=="exec")throw new Error("OAuth native approval applies to exec only");
  if(grant.approvalChannel==="chat-plan-signal"){
    if(grant.revokedAt!==undefined||grant.expiresAt<=Date.now()||grant.uses>=grant.maxUses)throw new Error("Chat plan grant expired or exhausted");
    const cmdOk=!grant.commands?.length||grant.commands.includes(req.executable);
    if(!cmdOk)throw new Error("Chat plan approval does not cover executable");
    return {grantId:grant.grantId,requestId:pending.requestId,subjectId,projectId:canonicalProjectId??projectId,executable:req.executable,args:req.args,expiresAt:grant.expiresAt,approvalChannel:"chat-plan-signal"};
  }
  if(pending.request.nativeBinding){
    if(!nativeBinding||JSON.stringify(pending.request.nativeBinding)!==JSON.stringify(nativeBinding)||JSON.stringify(grant.nativeBinding)!==JSON.stringify(nativeBinding))throw new Error("Native approval target changed; request a fresh scoped approval");
  } else if(nativeBinding) {
    throw new Error("Native approval target changed; legacy approval cannot authorize an attested worker target");
  }
  if(!grant.commandSpecs?.some(c=>c.executable===req.executable&&JSON.stringify(c.args??[])===JSON.stringify(req.args)))throw new Error("Native approval requires exact argv");
  const query:CapabilityRequest={...pending.request,subjectId,projectId:pending.request.projectId,capability:"host.exec",path:targetPath,command:{executable:req.executable,args:req.args},nativeBinding};
  if(!grant.profileId||!grantMatches(query,grant,Date.now(),grant.profileId)||new CapabilityPolicyEngine(getPolicyProfile(grant.profileId),[grant]).evaluatePreview(query).grantId!==grant.grantId)throw new Error("Native human approval does not match request");
  return {grantId:grant.grantId,requestId:pending.requestId,subjectId,projectId:canonicalProjectId??projectId,executable:req.executable,args:req.args,expiresAt:grant.expiresAt,...(nativeBinding?{nativeBinding}:{})};
}
function authorizeOAuthNativeWrite(subjectId:string,projectId:string,root:string,req:NativeRequest,approvals?:ApprovalBroker,canonicalProjectId?:string){
  if(!approvals)throw new Error("Native approval broker unavailable");
  const pending=approvals.getPending(req.approvalRequestId!);
  const grant=pending?.grantId?approvals.getGrant(pending.grantId):undefined;
  const slug=(s:string)=>s.toLowerCase().replace(/[^a-z0-9]+/g,'');
  const allowed=[projectId,canonicalProjectId].filter(Boolean).map(s=>slug(s!));
  if(!pending||pending.status!=="approved"||!grant||pending.request.subjectId!==subjectId||!allowed.includes(slug(pending.request.projectId)))throw new Error("Native human approval is unavailable");
  if(req.op!=="write"&&req.op!=="patch"&&req.op!=="trash")throw new Error("OAuth native write approval applies to write, patch, or trash only");
  const targetPaths=req.op==="trash"?req.paths.map(p=>path.resolve(root,p)):[path.resolve(root,req.path)];
  const paths=grant.paths??[];
  const requestedPaths=pending.request.taskScope?.paths??(pending.request.path?[pending.request.path]:[]);
  if(paths.some(target=>!requestedPaths.some(allowed=>principalWithin(target,allowed)))||targetPaths.some(tp=>!paths.some(allowed=>principalWithin(tp,allowed))))throw new Error("Native write approval does not cover target path");
  for(const tp of targetPaths){
    const query:CapabilityRequest={...pending.request,subjectId,projectId:pending.request.projectId,capability:"host.write",path:tp,command:undefined};
    if(!grant.profileId||!grantMatches(query,grant,Date.now(),grant.profileId)||new CapabilityPolicyEngine(getPolicyProfile(grant.profileId),[grant]).evaluatePreview(query).grantId!==grant.grantId)throw new Error("Native human approval does not match request");
  }
  return {grantId:grant.grantId,requestId:pending.requestId,subjectId,projectId:canonicalProjectId??projectId,path:targetPaths[0]!,...(req.op==="trash"?{paths:targetPaths}:{}),nativeRequestDigest:canonicalNativeDigest(req),expiresAt:grant.expiresAt};
}
export function configurePrincipalApprovals(broker:AgentCoreBroker,approvals:ApprovalBroker){
  broker.validatePrincipalApproval=(job,now)=>{
    const approval=job.principalApproval;
    if(!approval)return true;
    try {
      if(!job.nativeRequest||approval.subjectId!==job.subjectId||approval.projectId!==job.projectId||approval.requestId!==job.nativeRequest.approvalRequestId||approval.nativeRequestDigest!==canonicalNativeDigest(job.nativeRequest)||approval.policyDigest!==principalPolicyForSubject(job.subjectId)?.digest||approval.expiresAt<=now)return false;
      const {grant,query,paths}=principalNativeScope(job.subjectId,job.projectId,job.projectRoot,job.nativeRequest,approvals);
      return grant.grantId===approval.grantId&&grant.expiresAt===approval.expiresAt&&JSON.stringify(paths)===JSON.stringify(approval.paths)&&grant.scopeDigest===grantScopeDigest(grant)&&grantMatches(query,{...grant,uses:Math.max(0,grant.uses-1)},now,grant.profileId)&&Boolean(grant.profileId)&&new CapabilityPolicyEngine(principalApprovalProfile(job.subjectId,getPolicyProfile(grant.profileId!)),[{...grant,uses:Math.max(0,grant.uses-1)}]).evaluatePreview(query,now).grantId===grant.grantId;
    }catch{return false;}
  };
}
