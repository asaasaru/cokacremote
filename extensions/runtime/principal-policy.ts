import type {CapabilityRequest,PolicyProfile} from "./capability-policy.js";
import type {AppConfig} from "./config.js";
import type {CallToolResult} from "@modelcontextprotocol/sdk/types.js";
import type {McpServer} from "@modelcontextprotocol/sdk/server/mcp.js";
import {authenticatedSubject} from "../../src/auth.js";
import {errorResult} from "../../src/tool-result.js";
import fs from "node:fs";
import path from "node:path";
import {createHash} from "node:crypto";
import * as z from "zod/v4";

// Removing a configured entry must never restore this subject's legacy access.
export const PROTECTED_SUBJECTS = new Set(["static:70f380adf39f1b7fa0ee3875"]);
const absolutePath=z.string().min(1).max(2048).refine(value=>path.isAbsolute(value)&&path.normalize(value)===value&&!value.split(path.sep).includes(".."),"Canonical absolute path required");
const principalSchema=z.object({
  subjectId:z.string().min(1).max(256),
  root:absolutePath,
  capabilities:z.array(z.enum(["host.read","host.write","host.exec"])).min(1).max(3),
  dataRoots:z.array(absolutePath).max(32).default([]),
  otpWriteRoots:z.array(absolutePath).max(32).default([]),
  protectedReadPaths:z.array(absolutePath).max(128),
  protectedWritePaths:z.array(absolutePath).max(128),
  revoked:z.boolean(),
  exec:z.discriminatedUnion("enabled",[z.object({enabled:z.literal(false)}).strict(),z.object({enabled:z.literal(true),isolation:z.literal("darwin-seatbelt-v1"),runtime:z.literal("workstation").optional(),commandPolicy:z.literal("user-path").optional()}).strict().refine(exec=>exec.commandPolicy!=="user-path"||exec.runtime==="workstation","user-path commands require workstation runtime")]),
}).strict();
const policySchema=z.object({version:z.literal(1),principals:z.array(principalSchema).max(128)}).strict();
export type PrincipalPolicyEntry=z.infer<typeof principalSchema>;
export interface PrincipalPolicy {entry:PrincipalPolicyEntry;digest:string}
export function principalWithin(candidate:string,root:string):boolean {
  // Mac host paths are case insensitive and canonically Unicode-equivalent.
  const macHost=/^\/users\//i.test(root);
  const normalized=(value:string)=>macHost?value.normalize("NFC").toLowerCase():value;
  const relative=path.relative(normalized(root),normalized(candidate));
  return relative===""||(!relative.startsWith(`..${path.sep}`)&&relative!==".."&&!path.isAbsolute(relative));
}

export function principalPolicyForSubject(subjectId:string):PrincipalPolicy|undefined {
  const file=process.env.COKA_PRINCIPAL_POLICY_FILE;
  if(!file){if(PROTECTED_SUBJECTS.has(subjectId))throw new Error("Protected principal policy is required");return undefined;}
  if(!path.isAbsolute(file))throw new Error("Principal policy must use an absolute path");
  for(let directory=path.dirname(file);;directory=path.dirname(directory)){
    const stat=fs.lstatSync(directory);
    if(!stat.isDirectory()||stat.isSymbolicLink()||(stat.mode&0o022)!==0||(process.getuid&&stat.uid!==0&&stat.uid!==process.getuid()))throw new Error("Unsafe principal policy directory");
    if(directory===path.dirname(directory))break;
  }
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  let raw:Buffer;
  try{
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||stat.size>65536||(stat.mode&0o077)!==0||(process.getuid&&stat.uid!==0&&stat.uid!==process.getuid()))throw new Error("Unsafe principal policy file");
    raw=fs.readFileSync(fd);
    if(raw.length>65536)throw new Error("Principal policy exceeds size limit");
  }finally{fs.closeSync(fd);}
  const policy=policySchema.parse(JSON.parse(raw.toString("utf8")));
  const subjects=new Set<string>();
  for(const entry of policy.principals){
    if(subjects.has(entry.subjectId))throw new Error("Duplicate principal policy subject");subjects.add(entry.subjectId);
    if(entry.exec.enabled!==entry.capabilities.includes("host.exec"))throw new Error("Exec capability and isolation registration must agree");
    if([...entry.protectedReadPaths,...entry.protectedWritePaths,...entry.otpWriteRoots].some(target=>![entry.root,...entry.dataRoots].some(root=>principalWithin(target,root))))throw new Error("Protected paths must remain within the principal root");
  }
  if([...PROTECTED_SUBJECTS].some(subject=>!subjects.has(subject)))throw new Error("Protected principal entry is required");
  const entry=policy.principals.find(item=>item.subjectId===subjectId);
  return entry?{entry,digest:createHash("sha256").update(raw).digest("hex")}:undefined;
}

export function enforcePrincipalPolicy(subjectId:string,projectRoot:string,capability:string,targets:string[],approvedPaths:string[]=[]):string|undefined {
  const principal=principalPolicyForSubject(subjectId);
  if(!principal)return undefined;
  const {entry,digest}=principal;
  if(entry.revoked)throw new Error("Principal policy revoked");
  if(!entry.capabilities.includes(capability as "host.read"|"host.write"|"host.exec"))throw new Error("Principal capability denied");
  const root=path.resolve(projectRoot);
  if(!principalWithin(root,entry.root))throw new Error("Project outside principal root");
  if(capability==="host.exec"){
    if(!entry.exec.enabled)throw new Error("Principal exec isolation is not enabled");
    if(entry.protectedReadPaths.some(p=>principalWithin(root,p)))throw new Error("Principal protected exec working directory denied");
    return digest;
  }
  if(!targets.length)throw new Error("Principal file operation requires an explicit path");
  for(const target of targets){
    if(target.split(/[\\/]/).includes(".."))throw new Error("Principal path traversal rejected");
    const absolute=path.resolve(root,target);
    if(!(principalWithin(absolute,entry.root)&&principalWithin(absolute,root))&&!entry.dataRoots.some(dataRoot=>principalWithin(absolute,dataRoot)))throw new Error("Path outside principal root");
    if(absolute.split(path.sep).some(part=>[".git",".ssh","local-config","credentials","secrets"].includes(part.toLowerCase())||part.toLowerCase().startsWith(".env")||/\.(pem|key)$/i.test(part)))throw new Error("Principal sensitive path denied");
    if(entry.protectedReadPaths.some(p=>principalWithin(absolute,p))||(capability==="host.write"&&entry.protectedWritePaths.some(p=>principalWithin(absolute,p))&&!approvedPaths.some(p=>principalWithin(absolute,p)&&entry.otpWriteRoots.some(r=>principalWithin(p,r)))))throw new Error("Principal protected path denied");
  }
  return digest;
}

type WorkspaceConfig=Pick<AppConfig,"allowedPathRoot"|"defaultCwd"|"executorUrl"|"fileServiceSocket">;
/** An operator may restore the pre-existing, separately isolated container workspace. */
export function principalWorkspaceAllowed(entry:PrincipalPolicyEntry,config:WorkspaceConfig={
  allowedPathRoot:process.env.MCP_ALLOWED_PATH_ROOT,defaultCwd:process.env.MCP_DEFAULT_CWD??"",
  executorUrl:process.env.MCP_EXECUTOR_URL,fileServiceSocket:process.env.MCP_FILE_SERVICE_SOCKET,
}):boolean {
  const root=process.env.COKA_PRINCIPAL_WORKSPACE_ROOT;
  const subjectAllowed = !process.env.COKA_PRINCIPAL_WORKSPACE_SUBJECT || process.env.COKA_PRINCIPAL_WORKSPACE_SUBJECT===entry.subjectId || entry.subjectId.startsWith("oauth:");
  return !entry.revoked && entry.exec.enabled && entry.capabilities.includes("host.read") && entry.capabilities.includes("host.write") &&
    subjectAllowed && root==="/work/sandbox" &&
    config.allowedPathRoot===root && principalWithin(config.defaultCwd,root) &&
    config.executorUrl==="unix:/run/executor/service.sock" && config.fileServiceSocket==="/run/files/service.sock";
}

/** Default denial remains unless the operator explicitly restores isolated workspace tools. */
export function principalGuardedRegistration(server:McpServer,config?:WorkspaceConfig):McpServer["registerTool"] {
  const register = (name:string,definition:unknown,handler:(...args:any[])=>CallToolResult|Promise<CallToolResult>) => server.registerTool(name,definition as any,async(...args:any[])=>{
    try {
      const principal=principalPolicyForSubject(authenticatedSubject(args[1]));
      if(principal&&!principalWorkspaceAllowed(principal.entry,config)) throw new Error("Registered principal must use host_file_read/host_file_write_cas or native-direct-v1; workspace tools are denied");
    } catch(error) {return errorResult(error);}
    return handler(...args);
  });
  return register as McpServer["registerTool"];
}

export function principalExecRuntimeMetadata(entry:PrincipalPolicyEntry){
  const workstation=entry.exec.enabled&&entry.exec.runtime==="workstation";
  const userPath=workstation&&entry.exec.enabled&&entry.exec.commandPolicy==="user-path";
  return {
    execCommandPolicy:userPath?"user-path":"operator-list",
    execRuntime:entry.exec.enabled?(workstation?"workstation":"bounded"):null,
    execHome:entry.exec.enabled?(workstation?"user":"project"):null,
    execNetwork:entry.exec.enabled?(workstation?"outbound-and-local":"denied"):null,
    execRuntimeGuidance:!entry.exec.enabled?"Host execution is disabled.":workstation
      ?"Native development execution uses real HOME, user runtime launchers, provider state/cache/temp and outbound/local networking. Protected reads, management writes, secrets and OTP constraints remain enforced; file API roots remain unchanged. "+(userPath?"Operator-enabled basename PATH commands are available; options.commands still lists the global operator allowlist used by other principals.":"Commands remain limited to the global operator allowlist in options.commands.")
      :"Native execution uses project HOME and bounded runtime paths; networking is denied. Protected paths and OTP constraints remain enforced.",
  };
}

/** Routing advice only: never issues a grant or consumes approval state. */
export function principalCapabilityAdvice(subjectId:string,capability:string,target?:string):Record<string,unknown>|undefined {
  const principal=principalPolicyForSubject(subjectId);
  if(!principal)return undefined;
  const entry=principal.entry;
  const common={...principalExecRuntimeMetadata(entry),root:entry.root,requiredProfile:"native-direct-v1",preferredTools:["host_file_read","host_file_write_cas"],execEnabled:entry.exec.enabled,execIsolation:entry.exec.enabled?entry.exec.isolation:null};
  if(entry.revoked)return {...common,decision:"BLOCKED_POLICY",reasonCode:"PRINCIPAL_REVOKED",nextAction:"STOP",reason:"Operator registration is revoked."};
  if(!entry.capabilities.includes(capability as "host.read"|"host.write"|"host.exec"))return {...common,decision:"BLOCKED_POLICY",reasonCode:"PRINCIPAL_CAPABILITY_DENIED",nextAction:"USE_NATIVE_DIRECT_FILE_OPERATIONS",reason:"Only registered Native file capabilities are available; arbitrary execution and delegation are disabled."};
  try {if(target)enforcePrincipalPolicy(subjectId,entry.root,capability,[target]);}
  catch {return {...common,decision:"BLOCKED_POLICY",reasonCode:"PRINCIPAL_PATH_DENIED",nextAction:"USE_APPROVED_NATIVE_PATH",reason:"The path is outside the registered ordinary file scope."};}
  return {...common,decision:"NATIVE_DIRECT_REQUIRED",reasonCode:entry.exec.enabled?"PERMANENT_NATIVE_EXEC_POLICY":"PERMANENT_NATIVE_FILE_POLICY",nextAction:capability==="host.exec"?"USE_NATIVE_DIRECT":"USE_NATIVE_DIRECT_FILE_OPERATIONS",reason:entry.exec.enabled?"Use registered Native operations with OS-confined execution; no per-command OTP is required. Host execution uses Native; separately registered container tools are reported in execution_status.":"Use the registered Native file tools; a capability OTP request is unnecessary. This advice does not authorize legacy execution."};
}

/** Validate every requested scope member before exposing the existing human broker. */
export function principalApprovalEligible(request:CapabilityRequest):boolean {
  const principal=principalPolicyForSubject(request.subjectId);
  if(!principal)return false;
  const {entry}=principal;
  if(entry.revoked || !request.path || !["host.write","host.exec"].includes(request.capability))return false;
  const paths=request.taskScope?.paths??[request.path];
  const capabilities=request.taskScope?.capabilities??[request.capability];
  if(request.capability==="host.write"&&!paths.some(target=>entry.protectedWritePaths.some(root=>principalWithin(target,root))))return false;
  if(!paths.length||paths.length>32||!paths.some(root=>principalWithin(request.path!,root))||capabilities.some(c=>!["host.read","host.write","host.exec"].includes(c)||!entry.capabilities.includes(c as "host.read"|"host.write"|"host.exec")))return false;
  if(capabilities.includes("host.exec")&&(!entry.exec.enabled||!request.command&& !request.taskScope?.commandSpecs?.length))return false;
  if(request.command&&!/^[A-Za-z0-9._+-]+$/.test(request.command.executable))return false;
  if(request.taskScope?.commandSpecs?.some(c=>!/^[A-Za-z0-9._+-]+$/.test(c.executable)))return false;
  if(request.taskScope?.networkTargets?.length)return false;
  try {
    for(const target of [...paths,...(request.writeTargets??[])]){
      if(!path.isAbsolute(target)||!entry.otpWriteRoots.some(root=>principalWithin(target,root)))return false;
      enforcePrincipalPolicy(request.subjectId,entry.root,"host.write",[target],[target]);
      if(capabilities.includes("host.read"))enforcePrincipalPolicy(request.subjectId,entry.root,"host.read",[target]);
    }
    return true;
  }catch{return false;}
}

/** The operator's user-path choice applies to scoped exact-argv OTP requests too. */
export function principalApprovalProfile(subjectId:string,profile:PolicyProfile):PolicyProfile{
  const principal=principalPolicyForSubject(subjectId);
  const exec=principal?.entry.exec;
  if(!principal||principal.entry.revoked||!exec?.enabled||exec.runtime!=="workstation"||exec.commandPolicy!=="user-path")return profile;
  return {...profile,approvalRequired:profile.approvalRequired.map(rule=>rule.capability==="host.exec"?{...rule,commands:undefined}:rule)};
}
