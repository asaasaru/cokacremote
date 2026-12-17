import { createHmac } from "node:crypto";
import express from "express";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import { loadTelegramTotpSettings, registerTelegramTotpRoutes, TelegramTotpVerifier } from "../extensions/runtime/telegram-totp-approval.js";

const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // RFC 6238 published test vector ONLY
const bridgeKey = "TEST_BRIDGE_KEY_NOT_A_PRODUCTION_CREDENTIAL_123456";
const chatId = "123456789";
const env = {MCP_TELEGRAM_TOTP_ENABLED:"true",MCP_TELEGRAM_TOTP_SECRET:secret,
  MCP_TELEGRAM_APPROVAL_BRIDGE_KEY:bridgeKey,MCP_TELEGRAM_APPROVAL_CHAT_IDS:chatId};

function generateOtp(seed: Buffer, time = Date.now()): string {
  const counter = Math.floor(time / 30000);
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1",seed).update(msg).digest();
  const offset = digest[digest.length - 1]! & 15;
  return String((digest.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6,"0");
}

describe("Telegram Coka approval with RFC 6238 OTP", () => {
  afterEach(() => { /* no process.env mutation */ });

  it("disables the route unless all independent secrets are configured", () => {
    expect(loadTelegramTotpSettings({})).toBeUndefined();
    expect(() => loadTelegramTotpSettings({...env,MCP_TELEGRAM_APPROVAL_BRIDGE_KEY:"short"})).toThrow();
    expect(() => loadTelegramTotpSettings({...env,MCP_OAUTH_APPROVAL_KEY:bridgeKey})).toThrow();
    expect(() => loadTelegramTotpSettings({...env,MCP_TELEGRAM_APPROVAL_CHAT_IDS:""})).toThrow();
  });

  it("verifies RFC vector and makes each timestep nonreusable", () => {
    const settings = loadTelegramTotpSettings(env)!;
    const verifier = new TelegramTotpVerifier(settings);
    expect(verifier.verify("vector","287082",59_000)).toBe(true);
    expect(verifier.verify("other","287082",59_000)).toBe(false);
    expect(verifier.verify("wrong","000000",59_000)).toBe(false);
  });

  it("requires private bot bridge + allowed chat + OTP, issues one-use scoped grant", async () => {
    const audit=vi.spyOn(console,"info").mockImplementation(()=>undefined);
    const settings = loadTelegramTotpSettings(env)!;
    const broker = new ApprovalBroker();
    const app = express();
    registerTelegramTotpRoutes(app,broker,settings);
    const server = app.listen(0,"127.0.0.1");
    await new Promise<void>((resolve,reject) => { server.once("listening",resolve); server.once("error",reject); });
    try {
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("no server address");
      const url = `http://127.0.0.1:${addr.port}/internal/telegram-totp-approval`;
      const req = {capability:"host.write" as const,subjectId:"user-a",projectId:"connector",path:"/tmp/safe.txt"};
      const pending = broker.requestApproval(req);
      const otp = generateOtp(settings.seed);
      const body = {requestId:pending.requestId,chatId,decision:"approve",otp};
      const post = async (data:unknown,key=bridgeKey) => fetch(url,{
        method:"POST", headers:{"Content-Type":"application/json","Authorization":"Bearer "+key},
        body:JSON.stringify(data)});
      expect((await post(body,"wrong")).status).toBe(401);
      const unregistered = await post({...body,chatId:"999999999"});
      expect(unregistered.status).toBe(400);
      expect(await unregistered.json()).toEqual({status:"unregistered_telegram_user"});
      const malformed = await post({...body,requestId:"invalid"});
      expect(malformed.status).toBe(400);
      expect(await malformed.json()).toEqual({status:"invalid_request_format"});
      expect((await post({...body,otp:"abc"})).status).toBe(401);
      const approved = await post(body);
      expect(approved.status).toBe(200);
      expect(broker.getStatusDetails(pending.requestId)?.grantStatus).toBe("active");
      const grant = broker.getGrant(broker.getPending(pending.requestId)!.grantId!)!;
      expect(grant.maxUses).toBe(1);
      expect(grant.paths).toEqual(["/tmp/safe.txt"]);
      expect(grant.approvalChannel).toBe("telegram-totp");
      const auditText=audit.mock.calls.map(call=>String(call[0])).join("\n");
      expect(auditText).toContain('"outcome":"approved"');
      for(const sensitive of [otp,secret,bridgeKey,chatId]) expect(auditText).not.toContain(sensitive);
      expect((await post(body)).status).toBe(410);

      const second = broker.requestApproval({...req,path:"/tmp/second.txt"});
      expect((await post({...body,requestId:second.requestId})).status).toBe(401);
      const blocked = broker.requestApproval({...req,capability:"secrets.read"});
      expect((await post({...body,requestId:blocked.requestId})).status).toBe(403);
    } finally {
      audit.mockRestore();
      await new Promise<void>((resolve,reject)=>server.close(err => err?reject(err):resolve()));
    }
  });

  it("single OTP covers plan approval, capability grant, and is reused across execution and verification", async () => {
    const settings = loadTelegramTotpSettings(env)!;
    const broker = new ApprovalBroker();
    const app = express();
    registerTelegramTotpRoutes(app, broker, settings);
    const server = app.listen(0, "127.0.0.1");
    await new Promise<void>((resolve, reject) => {
      server.once("listening", resolve);
      server.once("error", reject);
    });
    try {
      const addr = server.address();
      if (!addr || typeof addr === "string") throw new Error("no server address");
      const url = `http://127.0.0.1:${addr.port}/internal/telegram-totp-approval`;

      const planSha256 = "2c338c0b2c5dfc690af704af00a4c1d1baef79caa6d575a54c83b71236b5b880";
      const workflowId = "wf-single-otp-workflow-1";
      const taskReq = {
        capability: "host.write" as const,
        subjectId: "user-a",
        projectId: "connector",
        profileId: "coka-base",
        task: "project.write",
        workflowId,
        planId:"plan-fixture.md",
        planSha256,
        path: "/work/sandbox/file.txt",
      };

      const pending = broker.requestApproval(taskReq);
      const otp = generateOtp(settings.seed);
      const post = async (data: unknown) =>
        fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json", Authorization: "Bearer " + bridgeKey },
          body: JSON.stringify(data),
        });

      const response = await post({
        requestId: pending.requestId,
        chatId,
        decision: "approve",
        scopeDigest:broker.pendingScopeDigest(pending.request),
        otp,
      });
      expect(response.status).toBe(200);

      // Verify OTP proof was recorded on the broker
      const proof = broker.findVerifiedOtpProof({
        subjectId: "user-a",
        projectId: "connector",
        profileId: "coka-base",
        workflowId,
        planId:"plan-fixture.md",
        planSha256,
        task:"project.write",
        capability: "host.write",
        path: "/work/sandbox/file.txt",
      });
      expect(proof).toBeDefined();
      expect(proof?.channel).toBe("telegram-totp");
      expect(proof?.planSha256).toBe(planSha256);

      // Verify grant is task-scoped and allows multiple uses for workflow execution and verification
      const grant = broker.getGrant(broker.getPending(pending.requestId)!.grantId!)!;
      expect(grant.maxUses).toBe(100);
      expect(grant.expiresAt - grant.issuedAt).toBe(60 * 60_000);
      expect(grant.workflowId).toBe(workflowId);
      expect(grant.planSha256).toBe(planSha256);

      // Replay of same OTP is rejected
      expect((await post({ requestId: pending.requestId, chatId, decision: "approve", otp })).status).toBe(410);

      // Foreign workflowId does not match proof
      const foreignProof = broker.findVerifiedOtpProof({
        subjectId: "user-a",
        projectId: "connector",
        profileId: "coka-base",
        workflowId: "wf-foreign-workflow",
        planSha256,
        capability: "host.write",
      });
      expect(foreignProof).toBeUndefined();
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    }
  });
});

// Production flow: verify an actual published-vector-derived code through HTTP,
// then reuse its bounded authority across the approved actions and restart.
describe("durable OTP task approval", () => {
  it("lists protected pending scopes, persists replay/revocation and rejects widened actions", async () => {
    const {mkdtempSync,readFileSync,writeFileSync,rmSync,statSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const {join} = await import("node:path");
    const {CapabilityPolicyEngine} = await import("../extensions/runtime/capability-policy.js");
    const {baseCokaProfile} = await import("../extensions/runtime/policy-profiles.js");
    const directory = mkdtempSync(join(tmpdir(),"otp-task-test-"));
    const stateFile = join(directory,"approval-state.json");
    const settings = loadTelegramTotpSettings(env)!;
    const broker = new ApprovalBroker();
    const app = express();
    registerTelegramTotpRoutes(app,broker,settings,stateFile);
    const server=app.listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>server.once("listening",resolve));
    try {
      const address=server.address();
      if(!address||typeof address==="string")throw new Error("no address");
      const url=`http://127.0.0.1:${address.port}/internal/telegram-totp-approval`;
      const post=(body:unknown,key=bridgeKey)=>fetch(url,{method:"POST",headers:{"Content-Type":"application/json",Authorization:`Bearer ${key}`},body:JSON.stringify(body)});
      const request={capability:"host.write" as const,subjectId:"task-owner",projectId:"fixture",profileId:"coka-base",task:"project.write",workflowId:"wf-durable",planId:"plan-fixture.md",planSha256:"a".repeat(64),path:"/tmp/otp-project",writeTargets:["/tmp/otp-project"],taskScope:{capabilities:["host.read","host.write","host.exec"] as const,paths:["/tmp/otp-project"],commandSpecs:[{executable:"npm",args:["test"]}],tasks:["project.read","project.write","project.test","project.exec"]}};
      const pending=broker.requestApproval({...request,taskScope:{...request.taskScope,capabilities:[...request.taskScope.capabilities]}});
      expect((await post({decision:"list",chatId},"wrong")).status).toBe(401);
      expect((await post({decision:"list",chatId:"999999"})).status).toBe(400);
      const list=await (await post({decision:"list",chatId})).json() as {requests:{scopeDigest:string;requestId:string}[]};
      expect(list.requests[0]?.requestId).toBe(pending.requestId);
      expect(list.requests[0]?.scopeDigest).toMatch(/^[a-f0-9]{64}$/);
      const otp=generateOtp(settings.seed);
      const approval={requestId:pending.requestId,chatId,decision:"approve",otp,scopeDigest:list.requests[0]!.scopeDigest};
      expect((await post({...approval,scopeDigest:"b".repeat(64)})).status).toBe(409);
      expect((await post(approval)).status).toBe(200);
      const grant=broker.activeGrants()[0]!;
      expect(grant.scopeDigest).toBe(list.requests[0]!.scopeDigest);
      expect(grant.expiresAt-grant.issuedAt).toBe(3600000);
      const engine=new CapabilityPolicyEngine(baseCokaProfile,broker.activeGrants());
      const base={subjectId:request.subjectId,projectId:request.projectId,profileId:request.profileId,workflowId:request.workflowId,planId:request.planId,planSha256:request.planSha256,path:request.path,writeTargets:request.writeTargets};
      expect(engine.evaluate({...base,capability:"host.write",task:"project.write"}).decision).toBe("ALLOW");
      expect(engine.evaluate({...base,capability:"host.exec",task:"project.test",command:{executable:"npm",args:["test"]}}).decision).toBe("ALLOW");
      expect(engine.evaluatePreview({...base,capability:"host.exec",task:"project.test",command:{executable:"npm",args:["install"]}}).decision).toBe("APPROVAL_REQUIRED");
      expect(engine.evaluatePreview({...base,capability:"host.write",task:"project.write",path:"/tmp/elsewhere"}).decision).toBe("APPROVAL_REQUIRED");
      expect(engine.evaluatePreview({...base,capability:"host.write",task:"project.write",planSha256:undefined}).decision).toBe("APPROVAL_REQUIRED");
      expect(engine.evaluatePreview({...base,capability:"docker.socket",task:"project.exec"}).decision).toBe("DENY");
      broker.persist();
      expect(statSync(stateFile).mode & 0o077).toBe(0);
      const raw=readFileSync(stateFile,"utf8");
      expect(raw).not.toContain(bridgeKey);
      expect(raw).not.toContain(secret);
      const restarted=new ApprovalBroker();
      restarted.configurePersistence(stateFile,bridgeKey);
      expect(new TelegramTotpVerifier(settings,restarted).verify("new-request",otp)).toBe(false);
      expect(restarted.getGrant(grant.grantId)?.uses).toBe(2);
      expect(restarted.findVerifiedOtpProof({...base,task:"project.write",capability:"host.write"})).toBeDefined();
      restarted.finishWorkflow(request.subjectId,request.workflowId);
      const afterCompletion=new ApprovalBroker();
      afterCompletion.configurePersistence(stateFile,bridgeKey);
      expect(afterCompletion.findVerifiedOtpProof({...base,task:"project.write",capability:"host.write"})).toBeUndefined();
      expect(afterCompletion.activeGrants()).toHaveLength(0);
      const envelope=JSON.parse(readFileSync(stateFile,"utf8"));
      envelope.payload=envelope.payload.replace('"uses":2','"uses":0');
      writeFileSync(stateFile,JSON.stringify(envelope),{mode:0o600});
      expect(()=>new ApprovalBroker().configurePersistence(stateFile,bridgeKey)).toThrow("integrity");
    } finally {
      await new Promise<void>(resolve=>server.close(()=>resolve()));
      rmSync(directory,{recursive:true,force:true});
    }
  });
});

describe("OTP to CPAA transport boundary", () => {
  it.each(["absolute", "relative"])("emits the internal approval signal and revokes on completion (%s target)", async (targetStyle) => {
    const {createHash} = await import("node:crypto");
    const {mkdtempSync,rmSync,writeFileSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const {join} = await import("node:path");
    const {Client} = await import("@modelcontextprotocol/sdk/client/index.js");
    const {StreamableHTTPClientTransport} = await import("@modelcontextprotocol/sdk/client/streamableHttp.js");
    const {loadRuntimeConfig:loadConfig} = await import("../extensions/runtime/config.js");
    const {createRuntimeServices,registerRuntimeRoutes,registerRuntimeTools} = await import("../extensions/runtime/index.js");
    const {createMcpServer}=await import("../src/mcp-server.js");
    const {startOperationalHttpServer} = await import("../src/http-server.js");
    const root=mkdtempSync(join(tmpdir(),"otp-cpaa-test-"));
    const deviceKey="PUBLIC_TEST_DEVICE_KEY_NOT_PRODUCTION_12345";
    const seedBroker=new ApprovalBroker();seedBroker.configurePersistence(join(root,"approvals.json"),bridgeKey);seedBroker.persist();
    writeFileSync(join(root,"integrity.key"),bridgeKey,{mode:0o600});
    const config=loadConfig({MCP_AUTH_TOKEN:"fixture-mcp-token",MCP_HOST:"127.0.0.1",MCP_ALLOWED_ROOTS:root,MCP_DEFAULT_CWD:root,MCP_APPROVAL_NATIVE:"true",MCP_EXECUTION_NATIVE:"true",MCP_APPROVAL_STATE_FILE:join(root,"approvals.json"),MCP_APPROVAL_STATE_KEY_FILE:join(root,"integrity.key"),MCP_AGENTCORE_STATE_FILE:join(root,"state.json"),MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON:JSON.stringify({fixture:createHash("sha256").update(deviceKey).digest("hex")})},root);
    config.port=0;
    const runtime=createRuntimeServices(config);
    const services={...runtime,approvalBroker:runtime.approvalBroker!,agentcoreBroker:runtime.agentcoreBroker!};
    const running=await startOperationalHttpServer(config,services,{buildTag:"fixture",registerRoutes:app=>registerRuntimeRoutes(app,config,services),createRequestServer:()=>createMcpServer(config,services,{registerAdditionalTools:server=>registerRuntimeTools(server,config,services)})});
    const address=running.httpServer.address();
    if(!address||typeof address==="string")throw new Error("missing address");
    const base=`http://127.0.0.1:${address.port}`;
    const app=express();
    const settings=loadTelegramTotpSettings(env)!;
    registerTelegramTotpRoutes(app,services.approvalBroker,settings,join(root,"approvals.json"));
    const otpServer=app.listen(0,"127.0.0.1");
    await new Promise<void>(resolve=>otpServer.once("listening",resolve));
    const otpAddress=otpServer.address();
    if(!otpAddress||typeof otpAddress==="string")throw new Error("missing OTP address");
    const client=new Client({name:"otp-cpaa-fixture",version:"1"});
    const transport=new StreamableHTTPClientTransport(new URL(`${base}/mcp`),{requestInit:{headers:{Authorization:"Bearer fixture-mcp-token"}}});
    const headers={"Content-Type":"application/json","x-coka-agentcore-device":"fixture","x-coka-agentcore-key":deviceKey};
    const devicePost=(route:string,body:unknown)=>fetch(`${base}/internal/agentcore/${route}`,{method:"POST",headers,body:JSON.stringify(body)});
    try {
      expect((await devicePost("register",{platform:"macos",version:"fixture",fingerprint:"public-fixture",projects:[{projectId:"otp-fixture",root}],backends:["agentcore.native"]})).status).toBe(200);
      await client.connect(transport);
      const binding={profileId:"coka-base",projectId:"otp-fixture",providerLabel:"native",path:root,workflowId:"wf-otp-e2e",planId:"plan-fixture.md",planSha256:"c".repeat(64),writeTargets:[targetStyle === "relative" ? "target.txt" : root]};
      const action={...binding,task:"project.write",capability:"host.write",workflowAction:"approve",instruction:"fixture bounded approval",mode:"auto"};
      const pendingBefore = services.approvalBroker.listPending().length;
      const missingPath = await client.callTool({name:"execution_request",arguments:{...binding,path:undefined,task:"project.read",capability:"host.read",workflowAction:"create",testIds:["fixture"],mode:"auto"}});
      expect(missingPath.isError).toBe(true);
      const missingTests = await client.callTool({name:"execution_request",arguments:{...binding,task:"project.read",capability:"host.read",workflowAction:"create",mode:"auto"}});
      expect(missingTests.isError).toBe(true);
      const incomplete = await client.callTool({name:"request_capability",arguments:{...binding,path:undefined,task:"project.write",capability:"host.write"}});
      expect(incomplete.isError).toBe(true);
      expect(services.approvalBroker.listPending()).toHaveLength(pendingBefore);
      const unapproved=await client.callTool({name:"execution_request",arguments:action});
      expect(unapproved.isError).toBe(true);
      const requested=await client.callTool({name:"request_capability",arguments:{...binding,task:"project.write",capability:"host.write",taskScope:{capabilities:["host.write","host.read"],paths:[root],tasks:["project.write","project.read"]}}});
      expect(requested.isError).not.toBe(true);
      expect(requested.structuredContent).toMatchObject({approvalChannel:"telegram-totp",nextAction:"OPEN_EXISTING_BOT_APPROVAL_LIST"});
      expect(requested.structuredContent).not.toHaveProperty("approvalUrl");
      const requestId=String((requested.structuredContent as Record<string,unknown>).requestId);
      const pending=services.approvalBroker.getPending(requestId)!;
      const approval=await fetch(`http://127.0.0.1:${otpAddress.port}/internal/telegram-totp-approval`,{method:"POST",headers:{"Content-Type":"application/json",Authorization:`Bearer ${bridgeKey}`},body:JSON.stringify({requestId,chatId,decision:"approve",otp:generateOtp(settings.seed),scopeDigest:services.approvalBroker.pendingScopeDigest(pending.request)})});
      expect(approval.status).toBe(200);
      const approved=await client.callTool({name:"execution_request",arguments:action});
      expect(approved.isError).not.toBe(true);
      expect(approved.structuredContent).toMatchObject({decision:"ROUTE",transportStatus:"queued"});
      const queuedId=String((approved.structuredContent as Record<string,unknown>).transportRequestId);
      const queued=services.agentcoreBroker.getForDevice(queuedId,"fixture");
      expect(queued?.approvalSignal).toBe("1");
      expect(queued?.workflowId).toBe(binding.workflowId);
      expect((await devicePost("poll",{})).status).toBe(200);
      expect((await devicePost("result",{requestId:queuedId,status:"completed",result:{testsPassed:true}})).status).toBe(200);
      const verified=await client.callTool({name:"execution_request",arguments:{...action,task:"project.read",capability:"host.read",workflowAction:"verify"}});
      expect(verified.isError).not.toBe(true);
      const verifiedId=String((verified.structuredContent as Record<string,unknown>).transportRequestId);
      expect((await devicePost("poll",{})).status).toBe(200);
      expect((await devicePost("result",{requestId:verifiedId,status:"completed",result:{testsPassed:true}})).status).toBe(200);
      expect(services.approvalBroker.getStatusDetails(requestId)?.grantStatus).toBe("revoked");
      expect((await client.callTool({name:"execution_request",arguments:action})).isError).toBe(true);
      const cancelBinding={...binding,workflowId:"wf-otp-cancel"};
      const cancelRequested=await client.callTool({name:"request_capability",arguments:{...cancelBinding,task:"project.write",capability:"host.write"}});
      const cancelRequestId=String((cancelRequested.structuredContent as Record<string,unknown>).requestId);
      const cancelPending=services.approvalBroker.getPending(cancelRequestId)!;
      const cancelApproval=await fetch(`http://127.0.0.1:${otpAddress.port}/internal/telegram-totp-approval`,{method:"POST",headers:{"Content-Type":"application/json",Authorization:`Bearer ${bridgeKey}`},body:JSON.stringify({requestId:cancelRequestId,chatId,decision:"approve",otp:generateOtp(settings.seed,Date.now()+30000),scopeDigest:services.approvalBroker.pendingScopeDigest(cancelPending.request)})});
      expect(cancelApproval.status).toBe(200);
      const cancelQueued=await client.callTool({name:"execution_request",arguments:{...action,...cancelBinding}});
      expect(cancelQueued.isError).not.toBe(true);
      const cancelJobId=String((cancelQueued.structuredContent as Record<string,unknown>).transportRequestId);
      expect((await devicePost("poll",{})).status).toBe(200);
      expect((await devicePost("result",{requestId:cancelJobId,status:"cancelled",result:{summary:"operator cancelled fixture"}})).status).toBe(200);
      expect(services.approvalBroker.getStatusDetails(cancelRequestId)?.grantStatus).toBe("revoked");
    } finally {
      await client.close().catch(()=>undefined);
      await running.close();
      await new Promise<void>(resolve=>otpServer.close(()=>resolve()));
      rmSync(root,{recursive:true,force:true});
    }
  });
});


describe("expired request renewal",()=>{
 it("rechecks the original scope, deduplicates renewal and requires a fresh OTP",async()=>{
  const settings=loadTelegramTotpSettings(env)!;const broker=new ApprovalBroker(1000);
  const pending=broker.requestApproval({capability:"host.write",subjectId:"renew-owner",projectId:"fixture",profileId:"coka-base",path:"/tmp/renew-file",workflowId:"wf-renew",planId:"plan-fixture",planSha256:"a".repeat(64)},Date.now()-1000);
  const app=express();registerTelegramTotpRoutes(app,broker,settings);const server=app.listen(0,"127.0.0.1");await new Promise<void>(resolve=>server.once("listening",resolve));
  try{
   const address=server.address();if(!address||typeof address==="string")throw new Error("missing address");
   const post=(body:unknown)=>fetch(`http://127.0.0.1:${address.port}/internal/telegram-totp-approval`,{method:"POST",headers:{"Content-Type":"application/json",Authorization:`Bearer ${bridgeKey}`},body:JSON.stringify(body)});
   const scopeDigest=broker.pendingScopeDigest(pending.request);
   expect((await post({decision:"renew",chatId,requestId:pending.requestId,scopeDigest:"f".repeat(64)})).status).toBe(409);
   const response=await post({decision:"renew",chatId,requestId:pending.requestId,scopeDigest});expect(response.status).toBe(200);
   const renewed=await response.json() as {request:{requestId:string;scopeDigest:string}};expect(renewed.request.requestId).not.toBe(pending.requestId);expect(renewed.request.scopeDigest).toBe(scopeDigest);
   expect(broker.getPending(renewed.request.requestId)!.request).toEqual(pending.request);expect(broker.activeGrants()).toHaveLength(0);
   const again=await (await post({decision:"renew",chatId,requestId:pending.requestId,scopeDigest})).json() as typeof renewed;expect(again.request.requestId).toBe(renewed.request.requestId);
   const denied=broker.requestApproval({...pending.request,path:"/tmp/denied"});broker.denyFromTrustedChannel(denied.requestId);
   expect((await post({decision:"renew",chatId,requestId:denied.requestId,scopeDigest:broker.pendingScopeDigest(denied.request)})).status).toBe(409);
   const revoked=broker.requestApproval({...pending.request,path:"/tmp/revoked"});
   const revokedGrant=broker.approveFromTrustedChannel(revoked.requestId,{approvedBy:"fixture",approvalChannel:"operator-cli",subjectId:pending.request.subjectId,projectId:pending.request.projectId,profileId:"coka-base",capabilities:["host.write"],paths:["/tmp/revoked"],ttlMs:1000,maxUses:1});broker.revokeFromTrustedChannel(revokedGrant.grantId);
   expect((await post({decision:"renew",chatId,requestId:revoked.requestId,scopeDigest:broker.pendingScopeDigest(revoked.request)})).status).toBe(409);
   const freshApproval=await post({decision:"approve",chatId,requestId:renewed.request.requestId,scopeDigest,otp:generateOtp(settings.seed)});expect(freshApproval.status).toBe(200);expect(broker.activeGrants()).toHaveLength(1);
   expect((await post({decision:"renew",chatId,requestId:pending.requestId,scopeDigest})).status).toBe(409);
   const hard=broker.requestApproval({...pending.request,capability:"secrets.read"},Date.now()-1000);
   expect((await post({decision:"renew",chatId,requestId:hard.requestId,scopeDigest:broker.pendingScopeDigest(hard.request)})).status).toBe(403);
  }finally{await new Promise<void>(resolve=>server.close(()=>resolve()));}
 });
});

describe("batch OTP approval", () => {
  it("includes the bound Native identity in the operator's approval list", async () => {
    const broker=new ApprovalBroker();
    const settings={seed:Buffer.from("JBSWY3DPEHPK3PXP"),bridgeKey:"b".repeat(48),allowedChatIds:new Set(["10001"])};
    const nativeBinding={deviceId:"mac",projectRoot:"/fixture",executable:"tool",executableSha256:"a".repeat(64),
      workerReleaseId:"release-1",workerManifestDigest:"b".repeat(64),serverPolicyDigest:"c".repeat(64)};
    broker.requestApproval({subjectId:"s",projectId:"p",profileId:"coka-base",capability:"host.exec",path:"/fixture",
      task:"project.exec",command:{executable:"tool",args:["--version"]},nativeBinding});
    const app=express();registerTelegramTotpRoutes(app,broker,settings);
    const server=app.listen(0,"127.0.0.1");await new Promise<void>(resolve=>server.once("listening",resolve));
    try {
      const addr=server.address() as {port:number};
      const response=await fetch(`http://127.0.0.1:${addr.port}/internal/telegram-totp-approval`,{
        method:"POST",headers:{"Content-Type":"application/json",Authorization:`Bearer ${settings.bridgeKey}`},
        body:JSON.stringify({decision:"list",chatId:"10001"}),
      });
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({requests:[{nativeBinding}]});
    } finally { await new Promise<void>(resolve=>server.close(()=>resolve())); }
  });
  it("approves two distinct projects with one OTP, issues separate grants, blocks replay, and rejects invalid batch items", async () => {
    const broker = new ApprovalBroker();
    const settings = {
      seed: Buffer.from("JBSWY3DPEHPK3PXP"),
      bridgeKey: "b".repeat(48),
      allowedChatIds: new Set(["10001"]),
    };
    const app = express();
    registerTelegramTotpRoutes(app, broker, settings);
    const server = await new Promise<ReturnType<typeof app.listen>>(resolve => {
      const listener = app.listen(0, "127.0.0.1", () => resolve(listener));
    });
    const addr = server.address() as { port: number };
    const post = (body: Record<string, unknown>) =>
      fetch(`http://127.0.0.1:${addr.port}/internal/telegram-totp-approval`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${settings.bridgeKey}` },
        body: JSON.stringify(body),
      });
    try {
      const p1 = broker.requestApproval({
        subjectId: "oauth:chatgpt", projectId: "connector", profileId: "coka-base",
        capability: "host.write", path: "/Users/vicmac/DevMac/connector/a.py", task: "project.write",
      });
      const p2 = broker.requestApproval({
        subjectId: "oauth:chatgpt", projectId: "sajulotto", profileId: "coka-base",
        capability: "host.exec", path: "/Users/vicmac/DevMac/Biz/sajuLotto",
        command: { executable: "npm", args: ["test"] }, task: "project.exec",
      });
      const d1 = broker.pendingScopeDigest(p1.request);
      const d2 = broker.pendingScopeDigest(p2.request);

      expect((await post({ decision: "approve_batch", chatId: "10001", otp: generateOtp(settings.seed), items: [{ requestId: p1.requestId, scopeDigest: d1 }, { requestId: p1.requestId, scopeDigest: d1 }] })).status).toBe(400);
      expect((await post({ decision: "approve_batch", chatId: "10001", otp: generateOtp(settings.seed), items: [{ requestId: p1.requestId, scopeDigest: d1 }, { requestId: p2.requestId, scopeDigest: "0".repeat(64) }] })).status).toBe(409);
      expect(broker.activeGrants()).toHaveLength(0);

      const otp = generateOtp(settings.seed);
      const ok = await post({
        decision: "approve_batch",
        chatId: "10001",
        otp,
        items: [{ requestId: p1.requestId, scopeDigest: d1 }, { requestId: p2.requestId, scopeDigest: d2 }],
      });
      expect(ok.status).toBe(200);
      const okBody = await ok.json() as { status: string; results: Array<{ requestId: string; status: string; grantId?: string }> };
      expect(okBody.status).toBe("approved");
      expect(okBody.results).toHaveLength(2);
      expect(broker.activeGrants()).toHaveLength(2);
      const consumed=broker.getGrant(okBody.results[0]!.grantId!)!;
      consumed.uses++;broker.persist();
      const history=await (await post({decision:"history",chatId:"10001"})).json() as {status:string;requests:Record<string,unknown>[]};
      expect(history.status).toBe("history");
      expect(history.requests).toHaveLength(2);
      expect(history.requests.find(r=>r.requestId===okBody.results[0]!.requestId)).toMatchObject({grantUses:1,maxUses:consumed.maxUses});
      expect(history.requests.find(r=>r.requestId===okBody.results[1]!.requestId)).toMatchObject({grantUses:0});
      expect(JSON.stringify(history)).not.toContain("10001");
      expect((await post({decision:"history",chatId:"99999"})).status).toBe(400);
      expect(broker.telegramApprovalHistory("99999")).toEqual([]);

      const p3 = broker.requestApproval({
        subjectId: "oauth:chatgpt", projectId: "connector", profileId: "coka-base",
        capability: "host.write", path: "/Users/vicmac/DevMac/connector/b.py", task: "project.write",
      });
      const replay = await post({
        decision: "approve_batch",
        chatId: "10001",
        otp,
        items: [{ requestId: p3.requestId, scopeDigest: broker.pendingScopeDigest(p3.request) }],
      });
      expect(replay.status).toBe(401);
    } finally {
      await new Promise<void>(resolve => server.close(() => resolve()));
    }
  });
});
