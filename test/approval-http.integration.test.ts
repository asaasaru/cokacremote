import express from "express";
import type { Server } from "node:http";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { createHmac, randomBytes, randomUUID } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import { ExecutorRegistry } from "../extensions/runtime/executor-registry.js";
import { registerApprovalRoutes, webPlanApprovalEligible } from "../extensions/runtime/approval-http.js";
import type { AgentCoreDeviceRegistration } from "../extensions/runtime/agentcore-broker.js";
import { grantMatches, type CapabilityRequest } from "../extensions/runtime/capability-policy.js";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";
import { registerTelegramTotpRoutes } from "../extensions/runtime/telegram-totp-approval.js";
const pairSeed=Buffer.from("12345678901234567890","ascii");
const pairBridge=randomBytes(32).toString("hex");
const pairChat="123456789";
function pairOtp(offset=0){const c=Buffer.alloc(8);c.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)+offset));const d=createHmac("sha1",pairSeed).update(c).digest();return String((d.readUInt32BE(d[d.length-1]!&15)&0x7fffffff)%1000000).padStart(6,"0");}
function browserPost(link:string,body:string,cookie?:string){return fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",origin:new URL(link).origin,"sec-fetch-site":"same-origin",...(cookie?{cookie}:{})},body});}
async function startPair(link:string){const r=await browserPost(link,"mode=plan-pair-start");expect(r.status).toBe(200);const cookie=r.headers.get("set-cookie")!;expect(cookie).toMatch(/HttpOnly/i);expect(cookie).toMatch(/Secure/i);expect(cookie).toMatch(/SameSite=Lax/i);const html=await r.text();expect(html).not.toContain('name="access_key"');return {cookie:cookie.split(";")[0]!,id:/\/coka browser ([a-f0-9-]{36})/.exec(html)![1]!};}
function confirmPair(url:string,id:string,otp=pairOtp(),bridge=pairBridge,chat=pairChat){return fetch(url+"/internal/telegram-totp-approval",{method:"POST",headers:{"Content-Type":"application/json","Authorization":"Bearer "+bridge},body:JSON.stringify({decision:"pair_browser",requestId:id,chatId:chat,otp})});}
async function pairBrowser(url:string,link:string,offset=0){const pair=await startPair(link);expect((await browserPost(link,"mode=plan-review",pair.cookie)).status).toBe(403);expect((await confirmPair(url,pair.id,pairOtp(offset))).status).toBe(200);expect((await browserPost(link,"mode=plan-review")).status).toBe(403);const review=await browserPost(link,"mode=plan-review",pair.cookie);expect(review.status).toBe(200);const cookie=review.headers.get("set-cookie")!.split(";")[0]!;expect(cookie).toMatch(/^__Host-coka-plan-session=/);expect((await browserPost(link,"mode=plan-review",pair.cookie)).status).toBe(403);return {review,cookie,pair};}
const servers: Server[] = [];
async function fixture(webPlanApprovalScopes: string[] = [], registry?:ExecutorRegistry, enrollmentContext?:()=>{devices:AgentCoreDeviceRegistration[];managedRoots:string[]}) {
  const app = express(); const broker = new ApprovalBroker(60_000);
  registerApprovalRoutes(app, {...loadConfig({MCP_AUTH_TOKEN:"fixture-mcp-token",MCP_DEFAULT_CWD:"/tmp"}, "/tmp"), oauthApprovalKey:"fixture-only-key",webPlanApprovalScopes,executorUrl:"unix:/tmp/fixture.sock",allowedPathRoot:"/work/sandbox"}, broker, registry,enrollmentContext);
  if(webPlanApprovalScopes.length)registerTelegramTotpRoutes(app,broker,{seed:pairSeed,bridgeKey:pairBridge,allowedChatIds:new Set([pairChat])});
  const server = app.listen(0, "127.0.0.1"); servers.push(server);
  await new Promise<void>(resolve => server.once("listening", resolve));
  return {broker, url:`http://127.0.0.1:${(server.address() as AddressInfo).port}`};
}
const request = {capability:"workspace.write" as const,subjectId:"fixture-owner",projectId:"fixture-project",path:"/test-only/target.txt"};
afterEach(async () => { for (const server of servers.splice(0)) await new Promise<void>(resolve => server.close(() => resolve())); });
describe("human approval page state", () => {
  it("reuses the registered browser for ordinary exact one-use review without a separate owner signature",async()=>{
    const {broker,url}=await fixture(["fixture-project:npm","fixture-project:docker"]);
    const dir=mkdtempSync(path.join(tmpdir(),"ordinary-web-test-"));
    try{
      broker.configurePersistence(path.join(dir,"state.json"),"synthetic-test-integrity-key");
      const req:CapabilityRequest={...request,capability:"workspace.exec",profileId:"coka-base",
        path:"/work/sandbox/fixture",task:"workspace.approved-exec-v1",command:{executable:"npm",args:["test"]}};
      const first=broker.requestApproval(req),second=broker.requestApproval({...req,command:{executable:"npm",args:["run","build"]}});
      const link=(id:string)=>url+"/approvals/"+id;
      expect(broker.approvalGuidance(link(first.requestId),req).approvalChannel).toBe("web-operator");
      const privileged={...req,command:{executable:"docker",args:["version"]}};
      expect(broker.prefersWebPlanApproval(privileged)).toBe(false);
      expect(broker.prefersWebPlanApproval({...req,projectId:"unregistered"})).toBe(false);
      expect(broker.prefersWebPlanApproval({...req,task:"workspace.signed-exec-v1"})).toBe(false);
      expect(broker.prefersWebPlanApproval({...req,capability:"host.exec"})).toBe(false);
      const {cookie}=await pairBrowser(url,link(first.requestId));
      const html=await (await fetch(link(second.requestId),{headers:{cookie}})).text();
      expect(html).toContain("별도 개인키 서명 없음");
      expect(html).not.toContain('name="access_key"');
      const challenge=/name="review_challenge" value="([^"]+)"/.exec(html)![1]!;
      const body="mode=plan-decision&decision=approve&review_challenge="+challenge;
      expect((await browserPost(link(second.requestId),body)).status).toBe(403);
      expect((await browserPost(link(first.requestId),body,cookie)).status).toBe(403);
      expect((await browserPost(link(second.requestId),"access_key=fixture-only-key&decision=approve",cookie)).status).toBe(403);
      expect((await browserPost(link(second.requestId),body,cookie)).status).toBe(200);
      expect(broker.ordinaryWorkspaceApproval(req.subjectId,second.requestId)).toMatchObject({decision:"VERIFIED_FOR_REVIEW",channel:"local-ui"});
      const grant=broker.activeGrants()[0]!;
      expect(grant.maxUses).toBe(1);expect(grant.commandSpecs).toEqual([{executable:"npm",args:["run","build"]}]);
      broker.claimSignedWorkspaceExecution(req.subjectId,second.requestId,grant.scopeDigest!,req.path!,second.request.command!);
      expect(broker.getStatusDetails(second.requestId)).toMatchObject({grantStatus:"exhausted",remainingUses:0});
      expect(()=>broker.claimSignedWorkspaceExecution(req.subjectId,second.requestId,grant.scopeDigest!,req.path!,second.request.command!)).toThrow();
      expect((await browserPost(link(second.requestId),body,cookie)).status).toBe(409);
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
  it("reuses authenticated operator review for exact CDH enrollment only; rejects unauthenticated, widened and replayed decisions",async()=>{
    const registry=new ExecutorRegistry();
    const {broker,url}=await fixture(["fixture-project:npm"],registry);
    const spec={executorId:"exec-mac-cdh-release",deviceId:"vicMac.local",platform:"macos",backend:"agentcore.antigravity",mode:"cpaa",
      role:"owner-bound-release-only-executor",purpose:"COKA_DEPLOYMENT",supportedWorkTypes:["build_test_debug","docker_container_deploy"],
      capabilities:["host.read","host.exec"],perReleaseHumanApprovalRequired:true,
      projectScopes:[{projectId:"connector",root:"/Users/vicmac/DevMac/connector",kind:"git",allowedTasks:["project.read","agentcore.canary","coka.build","coka.deploy","coka.release"],autoAllowWithinRegisteredScope:false,requiresPlanOrOtpForMutation:true}]};
    const enroll=registry.submitEnrollmentRequest("test-agent",spec,Date.now()-60*60_000).enrollmentRequest!;
    const bad=registry.submitEnrollmentRequest("test-agent",{...spec,capabilities:["host.read","host.exec","host.write"]}).enrollmentRequest!;
    const link=url+"/approvals/"+enroll.requestId;
    const badLink=url+"/approvals/"+bad.requestId;
    const unpaired=await fetch(link);
    expect(await unpaired.text()).toContain("최초 브라우저 연결");
    expect(registry.getExecutor(spec.executorId)).toBeUndefined();
    expect((await browserPost(link,"mode=enrollment-decision&decision=approve")).status).toBe(403);
    expect((await fetch(badLink)).status).toBe(409);
    const {review,cookie}=await pairBrowser(url,link);
    const html=await review.text();
    expect(html).toContain("실행기 등록 승인");
    expect(html).toContain(enroll.requestSha256);
    expect(html).toContain("별도 승인");
    const challenge=/name="review_challenge" value="([^"]+)"/.exec(html)![1]!;
    const body="mode=enrollment-decision&decision=approve&review_challenge="+challenge;
    expect((await browserPost(link,body)).status).toBe(403);
    expect((await browserPost(badLink,body,cookie)).status).toBe(409);
    const other=registry.submitEnrollmentRequest("other-test-agent",spec).enrollmentRequest!;
    const otherLink=url+"/approvals/"+other.requestId;
    expect((await browserPost(otherLink,body,cookie)).status).toBe(403);
    const otherHtml=await (await fetch(otherLink,{headers:{cookie}})).text();
    const otherChallenge=/name="review_challenge" value="([^"]+)"/.exec(otherHtml)![1]!;
    const denial="mode=enrollment-decision&decision=deny&review_challenge="+otherChallenge;
    expect((await browserPost(otherLink,denial,cookie)).status).toBe(200);
    expect(registry.getEnrollmentRequest(other.requestId)?.state).toBe("REJECTED");
    expect(registry.getExecutor(spec.executorId)).toBeUndefined();
    expect((await browserPost(otherLink,denial,cookie)).status).toBe(409);
    expect((await browserPost(link,body,cookie)).status).toBe(200);
    expect(registry.getExecutor(spec.executorId)?.perReleaseHumanApprovalRequired).toBe(true);
    expect(registry.getEnrollmentRequest(enroll.requestId)?.state).toBe("APPROVED");
    expect(broker.activeGrants()).toHaveLength(0);
    expect((await browserPost(link,body,cookie)).status).toBe(409);
    expect(await (await fetch(link)).text()).toContain("등록 승인 완료");
    expect(registry.getEnrollmentRequest(bad.requestId)?.state).toBe("OPERATOR_REVIEW_REQUIRED");
  });
  it("uses a previously paired human browser for exact ordinary managed root registration without key or a fresh OTP",async()=>{
    const registry=new ExecutorRegistry();
    const root="H:\\Audio";
    const spec={executorId:"exec-fixture-audio",deviceId:"fixture-windows",platform:"windows",backend:"agentcore.native",mode:"auto",
      role:"universal-host-executor",purpose:"AUDIO_PROJECT_EXECUTION",supportedWorkTypes:["file_ops","code_dev","command_script","build_test_debug"],
      capabilities:["host.read","host.write","host.exec"],perReleaseHumanApprovalRequired:false,
      projectScopes:[{projectId:"audio-fixture",root,kind:"directory",allowedTasks:["project.read","project.write","project.test","project.exec"],autoAllowWithinRegisteredScope:true,requiresPlanOrOtpForMutation:false}]};
    const device:AgentCoreDeviceRegistration={deviceId:"fixture-windows",platform:"windows",version:"fixture",fingerprint:"fixture",
      projects:[{projectId:"audio-fixture",root,kind:"directory"}],nativeDirect:true,backends:["agentcore.native"],registeredAt:1,lastSeenAt:2};
    let devices=[device]; const managedRoots=[root];
    const {broker,url}=await fixture(["fixture-project:npm"],registry,()=>({devices,managedRoots}));
    const first=registry.submitEnrollmentRequest("fixture-agent",{...spec,executorId:"exec-fixture-first"}).enrollmentRequest!;
    const link1=url+"/approvals/"+first.requestId;
    const {cookie}=await pairBrowser(url,link1);
    const enroll=registry.submitEnrollmentRequest("fixture-agent",spec).enrollmentRequest!;
    const link=url+"/approvals/"+enroll.requestId;
    const html=await (await fetch(link,{headers:{cookie}})).text();
    expect(html).toContain("등록된 브라우저");expect(html).toContain(enroll.requestSha256);expect(html).toContain(root);
    expect(html).not.toContain('name="access_key"');expect(html).not.toContain("최초 브라우저 연결");
    const challenge=/name="review_challenge" value="([^"]+)"/.exec(html)![1]!;
    const body="mode=enrollment-decision&decision=approve&review_challenge="+challenge;
    expect((await browserPost(link,body)).status).toBe(403);
    expect(registry.getExecutor(spec.executorId)).toBeUndefined();
    const foreign=await fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",origin:"https://other.invalid","sec-fetch-site":"cross-site",cookie},body});
    expect(foreign.status).toBe(403);
    devices=[{...device,projects:[{projectId:"audio-fixture",root:"H:\\Different",kind:"directory"}]}];
    expect((await browserPost(link,body,cookie)).status).toBe(409);
    devices=[device];managedRoots.splice(0,1,"F:\\Other");
    expect((await browserPost(link,body,cookie)).status).toBe(409);
    managedRoots.splice(0,1,root);
    const bad=registry.submitEnrollmentRequest("fixture-agent",{...spec,executorId:"exec-fixture-bad",projectScopes:[{...spec.projectScopes[0],root:"H:\\"}]}).enrollmentRequest!;
    expect((await fetch(url+"/approvals/"+bad.requestId,{headers:{cookie}})).status).toBe(409);
    const wild=registry.submitEnrollmentRequest("fixture-agent",{...spec,executorId:"exec-fixture-wild",projectScopes:[{...spec.projectScopes[0],projectId:"*",kind:"wildcard"}]}).enrollmentRequest!;
    expect((await fetch(url+"/approvals/"+wild.requestId,{headers:{cookie}})).status).toBe(409);
    const privileged=registry.submitEnrollmentRequest("fixture-agent",{...spec,executorId:"exec-fixture-privileged",capabilities:[...spec.capabilities,"package.install"]}).enrollmentRequest!;
    expect((await fetch(url+"/approvals/"+privileged.requestId,{headers:{cookie}})).status).toBe(409);
    expect((await browserPost(link,body,cookie)).status).toBe(200);
    expect(registry.getEnrollmentRequest(enroll.requestId)?.state).toBe("APPROVED");
    expect(registry.getExecutor(spec.executorId)?.projectScopes[0]?.root).toBe(root);
    expect(registry.getEnrollmentRequest(first.requestId)?.state).toBe("OPERATOR_REVIEW_REQUIRED");
    expect(broker.activeGrants()).toHaveLength(0);
    expect((await browserPost(link,body,cookie)).status).toBe(409);
  });
  it("shows protected pending scope without a web credential field", async () => {
    const {broker,url} = await fixture(); const pending = broker.requestApproval(request);
    const response = await fetch(`${url}/approvals/${pending.requestId}`);
    expect(response.status).toBe(200); const html=await response.text();expect(html).not.toContain('name="access_key"');expect(html).toContain("웹 간편 승인 대상이 아닙니다");
  });
  it("shows the bound device and executable identity to the approving operator", async () => {
    const {broker,url}=await fixture();
    const nativeBinding={deviceId:"mac-fixture",projectRoot:"/fixture",executable:"tool",executableSha256:"a".repeat(64),
      workerReleaseId:"release-1",workerManifestDigest:"b".repeat(64),serverPolicyDigest:"c".repeat(64)};
    const pending=broker.requestApproval({...request,capability:"host.exec",task:"project.exec",command:{executable:"tool",args:["--version"]},nativeBinding});
    const html=await (await fetch(`${url}/approvals/${pending.requestId}`)).text();
    for (const value of Object.values(nativeBinding)) expect(html).toContain(value);
  });
  it("hides expired approval inputs and explains expiration", async () => {
    const {broker,url} = await fixture(); const pending = broker.requestApproval(request,Date.now()-120_000);
    const response = await fetch(`${url}/approvals/${pending.requestId}`); const html = await response.text();
    expect(response.status).toBe(410); expect(html).toContain("만료"); expect(html).not.toContain("<form"); expect(html).not.toContain('name="access_key"');
  });
  it("separates approval history from an expired grant", async () => {
    const {broker,url} = await fixture(); const now = Date.now(); const pending = broker.requestApproval(request,now-120_000);
    broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"test",approvalChannel:"operator-cli",subjectId:"fixture-owner",projectId:"fixture-project",capabilities:["workspace.write"],ttlMs:10,maxUses:1},now-119_000);
    const response = await fetch(`${url}/approvals/${pending.requestId}`); const html = await response.text();
    expect(response.status).toBe(200); expect(html).toContain("approved"); expect(html).toContain("만료"); expect(html).not.toContain("<form");
  });
  it("does not infer restart for an unknown request without prior identity", async () => {
    const {url} = await fixture(); const response = await fetch(`${url}/approvals/${randomUUID()}`); const html = await response.text();
    expect(response.status).toBe(404); expect(html).toContain("실행 상태"); expect(html).not.toContain("서버가 재시작되었습니다");
  });
  it("explains a supplied instance mismatch without exposing a request", async () => {
    const {url} = await fixture(); const response = await fetch(`${url}/approvals/${randomUUID()}?serverInstanceId=${randomUUID()}`); const html = await response.text();
    expect(response.status).toBe(404); expect(html).toContain("인스턴스"); expect(html).not.toContain("<form");
  });
  it("preserves key authentication and rejects expired posts without a grant", async () => {
    const {broker,url} = await fixture(); const pending = broker.requestApproval(request);
    const wrong = await fetch(`${url}/approvals/${pending.requestId}`,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:"access_key=wrong&decision=approve"});
    expect(wrong.status).toBe(401);
    const expired = broker.requestApproval({...request,path:"/test-only/expired.txt"},Date.now()-120_000);
    const rejected = await fetch(`${url}/approvals/${expired.requestId}`,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:"access_key=fixture-only-key&decision=approve"});
    expect(rejected.status).toBe(410); expect(broker.activeGrants()).toHaveLength(0);
  });
  it("approves once and rejects replay without creating another grant", async () => {
    const {broker,url} = await fixture(); const pending = broker.requestApproval(request);
    const send = () => fetch(`${url}/approvals/${pending.requestId}`, {method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:"access_key=fixture-only-key&decision=approve&ttl=300000&max_uses=1"});
    expect((await send()).status).toBe(200);
    expect(broker.activeGrants()).toHaveLength(1);
    expect((await send()).status).toBe(409);
    expect(broker.activeGrants()).toHaveLength(1);
  });
  it("authenticates one Plan review and grants the full exact scope without OTP", async () => {
    const {broker,url} = await fixture(["fixture-project:npm"]);
    broker.otpEnabled = true;
    const plan: CapabilityRequest = {...request, capability:"workspace.exec", profileId:"coka-base",
      path:"/work/sandbox/fixture", task:"project.exec", workflowId:"wf-fixture",
      planId:"plan-fixture.md", planSha256:"a".repeat(64), title:"공용 Plan 검증",
      command:{executable:"npm",args:["test"]}, taskScope:{capabilities:["workspace.exec"],
        paths:["/work/sandbox/fixture"], tasks:["project.exec"],
        commandSpecs:[{executable:"npm",args:["test"]},{executable:"npm",args:["run","build"]}]}};
    const pending = broker.requestApproval(plan);
    const link = `${url}/approvals/${pending.requestId}`;
    expect(broker.approvalGuidance(link, pending.request).approvalChannel).toBe("web-operator");
    const page = await fetch(link);
    const html = await page.text();
    expect(page.headers.get("cache-control")).toBe("no-store");
    // Browser HTML form navigation must not suppress the Origin header.
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    for(const origin of ["null","https://outside.invalid"]){
      const denied=await fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",origin,"sec-fetch-site":"same-origin"},body:"mode=plan-pair-start"});
      expect(denied.status).toBe(403);expect(denied.headers.get("set-cookie")).toBeNull();
    }
    const crossSite=await fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",origin:new URL(link).origin,"sec-fetch-site":"cross-site"},body:"mode=plan-pair-start"});
    expect(crossSite.status).toBe(403);expect(crossSite.headers.get("set-cookie")).toBeNull();
    expect(html).toContain("공용 Plan 검증");
    expect(html).not.toContain("review_challenge");
    let cookie="";
    const post = (body:string, target=link, session=cookie) => fetch(target,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",...(session?{cookie:session}:{})},body});
    expect((await post("mode=plan-decision&decision=approve")).status).toBe(403);
    expect(html).not.toContain('name="access_key"');
    expect((await post("mode=plan-review&access_key=fixture-only-key")).status).toBe(403);
    expect(broker.activeGrants()).toHaveLength(0);
    const paired=await pairBrowser(url,link);
    const review=paired.review;cookie=paired.cookie;
    expect(broker.activeGrants()).toHaveLength(0);
    const scopePage = await review.text();
    expect(scopePage).toContain("build");
    expect(scopePage).toContain(broker.pendingScopeDigest(plan));
    const challenge = /name="review_challenge" value="([^"]+)"/.exec(scopePage)![1]!;
    const other=broker.requestApproval({...plan,planSha256:"b".repeat(64)});
    const decision = "mode=plan-decision&decision=approve&review_challenge="+challenge;
    expect((await post(decision,link,"")).status).toBe(403);
    expect((await post(decision,`${url}/approvals/${other.requestId}`)).status).toBe(403);
    expect((await post(decision)).status).toBe(200);
    const grant = broker.activeGrants()[0]!;
    expect(grant.approvalChannel).toBe("local-ui");
    expect(grant.commandSpecs).toEqual(plan.taskScope!.commandSpecs);
    expect(grant.scopeDigest).toBe(broker.pendingScopeDigest(plan));
    expect(grant.maxUses).toBe(2);
    expect(grantMatches({...plan,command:{executable:"npm",args:["run","build"]}},grant,Date.now(),"coka-base")).toBe(true);
    expect(grantMatches({...plan,command:{executable:"npm",args:["install"]}},grant,Date.now(),"coka-base")).toBe(false);
    expect((await post(decision)).status).toBe(409);
    expect(broker.activeGrants()).toHaveLength(1);
    expect(broker.findVerifiedOtpProof(plan)).toBeUndefined();
  });
  it("preserves OTP for unregistered and privileged scopes and supports operator denial", async () => {
    const {broker,url} = await fixture(["fixture-project:npm","fixture-project:docker"]);
    broker.otpEnabled=true;
    const base: CapabilityRequest = {...request,capability:"workspace.exec",profileId:"coka-base",
      path:"/work/sandbox/fixture",task:"project.exec",workflowId:"wf-fixture",planId:"plan-fixture.md",planSha256:"a".repeat(64),
      command:{executable:"npm",args:["test"]},taskScope:{capabilities:["workspace.exec"],paths:["/work/sandbox/fixture"],tasks:["project.exec"],
        commandSpecs:[{executable:"npm",args:["test"]}]}};
    const privileged=broker.requestApproval({...base,command:{executable:"docker",args:["version"]},
      taskScope:{...base.taskScope!,commandSpecs:[{executable:"docker",args:["version"]}]}});
    const pUrl=`${url}/approvals/${privileged.requestId}`;
    expect(broker.approvalGuidance(pUrl,privileged.request).approvalChannel).toBe("telegram-totp");
    expect((await (await fetch(pUrl)).text())).toContain("OTP");
    const pending=broker.requestApproval(base);
    const link=`${url}/approvals/${pending.requestId}`;
    let cookie="";
    const post=(body:string)=>fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",...(cookie?{cookie}:{})},body});
    expect((await post("access_key=fixture-only-key&decision=approve")).status).toBe(403);
    const paired=await pairBrowser(url,link);cookie=paired.cookie;
    const html=await paired.review.text();
    const challenge=/name="review_challenge" value="([^"]+)"/.exec(html)![1]!;
    expect((await post("mode=plan-decision&decision=deny&review_challenge="+challenge)).status).toBe(200);
    expect(broker.getStatusDetails(pending.requestId)?.status).toBe("denied");
    expect(broker.activeGrants()).toHaveLength(0);
  });
  it("reuses first operator authentication across Plans, rejects cross-site and wrong session, and logs out",async()=>{
    const {broker,url}=await fixture(["fixture-project:npm"]);
    broker.otpEnabled=true;
    const plan:CapabilityRequest={...request,capability:"workspace.exec",profileId:"coka-base",path:"/work/sandbox/fixture",task:"project.exec",workflowId:"wf-fixture",planId:"plan-fixture.md",planSha256:"a".repeat(64),command:{executable:"npm",args:["test"]},taskScope:{capabilities:["workspace.exec"],paths:["/work/sandbox/fixture"],tasks:["project.exec"],commandSpecs:[{executable:"npm",args:["test"]}]}};
    const one=broker.requestApproval(plan),two=broker.requestApproval({...plan,planSha256:"b".repeat(64)});
    const link=(id:string)=>url+"/approvals/"+id;
    const post=(id:string,body:string,cookie?:string,origin?:string)=>fetch(link(id),{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",...(cookie?{cookie}:{}),...(origin?{origin}:{})},body});
    const first=await pairBrowser(url,link(one.requestId));
    const cookie=first.cookie;
    expect(cookie).toMatch(/^__Host-coka-plan-session=/);
    expect(broker.activeGrants()).toHaveLength(0);
    const second=await fetch(link(two.requestId),{headers:{cookie}});
    const html=await second.text();
    expect(html).toContain("등록된 브라우저");
    expect(html).not.toContain('name="access_key"');
    expect(html).toContain('value="approve"');
    expect(html).toContain('value="deny"');
    const challenge=/name="review_challenge" value="([^"]+)"/.exec(html)![1]!;
    expect(broker.activeGrants()).toHaveLength(0);
    const decision="mode=plan-decision&decision=approve&review_challenge="+challenge;
    expect((await post(two.requestId,decision,cookie,"https://outside.invalid")).status).toBe(403);
    expect((await post(two.requestId,decision,cookie,"null")).status).toBe(403);
    expect((await post(two.requestId,decision)).status).toBe(403);
    const other=await pairBrowser(url,link(one.requestId),1);
    const otherCookie=other.cookie;
    expect((await post(two.requestId,decision,otherCookie)).status).toBe(403);
    const logout=await post(two.requestId,"mode=plan-logout&review_challenge="+challenge,cookie);
    expect(logout.status).toBe(200);
    expect((await post(two.requestId,decision,cookie)).status).toBe(403);
    const loggedOut=await (await fetch(link(two.requestId),{headers:{cookie}})).text();expect(loggedOut).not.toContain('name="access_key"');expect(loggedOut).toContain("최초 브라우저 연결");
    expect(broker.activeGrants()).toHaveLength(0);
    const review=await fetch(link(two.requestId),{headers:{cookie:otherCookie}});
    const newChallenge=/name="review_challenge" value="([^"]+)"/.exec(await review.text())![1]!;
    expect(review.headers.get("referrer-policy")).toBe("same-origin");
    expect((await browserPost(link(two.requestId),"mode=plan-decision&decision=approve&review_challenge="+newChallenge,otherCookie)).status).toBe(200);
    expect(broker.activeGrants()).toHaveLength(1);
    const manage=await fetch(url+"/approvals/session",{headers:{cookie:otherCookie}});
    const manageHtml=await manage.text();
    const logoutNonce=/name="logout_nonce" value="([^"]+)"/.exec(manageHtml)![1]!;
    const ended=await fetch(url+"/approvals/session",{method:"POST",headers:{cookie:otherCookie,"content-type":"application/x-www-form-urlencoded"},body:"logout_nonce="+logoutNonce});
    expect(ended.status).toBe(200);
    expect(await (await fetch(url+"/approvals/session",{headers:{cookie:otherCookie}})).text()).toContain("현재 인증된 운영자 세션이 없습니다");
    expect(broker.activeGrants()).toHaveLength(1);
  });
  it("expires the browser session at the absolute deadline and rejects unauthorized browser pairing",async()=>{
    const {broker,url}=await fixture(["fixture-project:npm"]);
    const plan:CapabilityRequest={...request,capability:"workspace.exec",profileId:"coka-base",path:"/work/sandbox/fixture",task:"project.exec",workflowId:"wf-expiry",planId:"plan-fixture.md",planSha256:"a".repeat(64),command:{executable:"npm",args:["test"]},taskScope:{capabilities:["workspace.exec"],paths:["/work/sandbox/fixture"],tasks:["project.exec"],commandSpecs:[{executable:"npm",args:["test"]}]}};
    const pending=broker.requestApproval(plan);
    const link=url+"/approvals/"+pending.requestId;
    const post=(body:string)=>fetch(link,{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body});
    const initial=await startPair(link);
    expect((await confirmPair(url,initial.id,pairOtp(),"wrong")).status).toBe(401);
    expect((await confirmPair(url,initial.id,pairOtp(),pairBridge,"999999999")).status).toBe(400);
    expect((await confirmPair(url,initial.id,"bad")).status).toBe(401);
    expect((await browserPost(link,"mode=plan-review",initial.cookie)).status).toBe(403);
    const {cookie}=await pairBrowser(url,link);
    expect(await (await fetch(url+"/approvals/session",{headers:{cookie}})).text()).toContain("현재 브라우저 인증 만료");
    const now=Date.now();
    const clock=vi.spyOn(Date,"now").mockReturnValue(now+7*24*60*60_000+1);
    try {
      expect(await (await fetch(url+"/approvals/session",{headers:{cookie}})).text()).toContain("현재 인증된 운영자 세션이 없습니다");
    }finally{clock.mockRestore();}
    expect((await confirmPair(url,initial.id,pairOtp())).status).toBe(401);
    expect((await post("mode=plan-review&access_key=fixture-only-key")).status).toBe(403);
    expect(broker.activeGrants()).toHaveLength(0);
  });
  it("requires exact operator registration and server-attested native scope", () => {
    const config={...loadConfig({MCP_ALLOW_NO_AUTH:"true",MCP_DEFAULT_CWD:"/tmp"}, "/tmp"),oauthApprovalKey:"fixture-only-key",webPlanApprovalScopes:["fixture-project:fixture-tool"]};
    const root="/work/sandbox/fixture";
    const nativeBinding={deviceId:"mac-fixture",projectRoot:root,executable:"fixture-tool",executableSha256:"a".repeat(64),workerReleaseId:"release-1",workerManifestDigest:"b".repeat(64),serverPolicyDigest:"c".repeat(64)};
    const req:CapabilityRequest={...request,capability:"host.exec",profileId:"coka-base",path:root,task:"project.exec",workflowId:"wf-fixture",
      planId:"plan-fixture.md",planSha256:"a".repeat(64),command:{executable:"fixture-tool",args:["--version"]},nativeBinding,
      taskScope:{capabilities:["host.exec"],paths:[root],tasks:["project.exec"],commandSpecs:[{executable:"fixture-tool",args:["--version"]}]}};
    expect(webPlanApprovalEligible(config,req)).toBe(true);
    expect(webPlanApprovalEligible({...config,webPlanApprovalScopes:[]},req)).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,nativeBinding:undefined})).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,projectId:"other"})).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,planSha256:"invalid"})).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,taskScope:{...req.taskScope!,paths:[root,"/other"]}})).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,taskScope:{...req.taskScope!,capabilities:["host.exec","host.write"]}})).toBe(false);
    expect(webPlanApprovalEligible(config,{...req,workflowRootScope:true})).toBe(false);
  });
  it("does not interpret untrusted instance hints as authorization or render HTML", async () => {
    const {broker,url} = await fixture();
    const html = await (await fetch(`${url}/approvals/${randomUUID()}?serverInstanceId=${encodeURIComponent('<script>alert(1)</script>')}`)).text();
    expect(html).not.toContain("<script>"); expect(html).not.toContain("서버가 재시작");
    expect(broker.activeGrants()).toHaveLength(0);
  });

});
