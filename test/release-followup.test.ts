import {describe,expect,it,vi} from "vitest";
import {mkdtempSync,rmSync} from "node:fs";
import {tmpdir} from "node:os";
import path from "node:path";
import {ApprovalBroker} from "../extensions/runtime/approval-broker.js";
import {approvalTtlAndUses} from "../extensions/runtime/telegram-totp-approval.js";
import type {CapabilityRequest} from "../extensions/runtime/capability-policy.js";
import type {AgentCoreJob} from "../extensions/runtime/agentcore-broker.js";
import {liveServerIdentity} from "../extensions/coka-client-catalog-gateway.js";
import {loadRuntimeConfig} from "../extensions/runtime/config.js";
import {createRuntimeServices} from "../extensions/runtime/index.js";

const req:CapabilityRequest={subjectId:"fixture-owner",projectId:"connector",profileId:"coka-base",
  capability:"host.exec",task:"coka.release",planId:"r-"+"a".repeat(16),planSha256:"a".repeat(64),
  command:{executable:"coka_deployment_hub.py",args:["cpaa-deploy","b".repeat(64),"c".repeat(64)]}};
const grantInput={approvedBy:"fixture-operator",approvalChannel:"telegram-totp" as const,
  subjectId:"fixture-owner",projectId:"connector",profileId:"coka-base",capabilities:["host.exec" as const],
  commands:["coka_deployment_hub.py"],commandSpecs:[req.command!],task:req.task,planId:req.planId,
  planSha256:req.planSha256,ttlMs:60000,maxUses:100,chatId:"fixture"};
describe("protected release followup",()=>{
  it("keeps releases single-use even when ordinary session grants are enabled",()=>{
    vi.stubEnv("COKA_SESSION_GRANT_DEFAULT","true");
    try {expect(approvalTtlAndUses(req).maxUses).toBe(1);
      expect(approvalTtlAndUses({...req,task:"project.exec"}).maxUses).toBe(100);}
    finally {vi.unstubAllEnvs();}
  });
  it("validates exact scope, OTP proof, persistent claim and no replay after restart",()=>{
    const dir=mkdtempSync(path.join(tmpdir(),"release-claim-"));
    try{
      const f=path.join(dir,"state.json"),key="synthetic-release-audit-key";
      const b=new ApprovalBroker();b.configurePersistence(f,key);
      const p=b.requestApproval(req);const g=b.approveFromTrustedChannel(p.requestId,grantInput);
      expect(g.maxUses).toBe(1);
      expect(()=>b.claimCokaReleaseGrant(req.subjectId,p.requestId,{...req,planSha256:"d".repeat(64)})).toThrow("MISMATCH");
      expect(()=>b.claimCokaReleaseGrant("other",p.requestId,req)).toThrow("Unknown");
      expect(b.getStatusDetails(p.requestId)?.remainingUses).toBe(1);
      b.claimCokaReleaseGrant(req.subjectId,p.requestId,req);
      expect(b.getStatusDetails(p.requestId)?.grantStatus).toBe("exhausted");
      expect(b.listRenewable().some(r=>r.requestId===p.requestId)).toBe(false);
      const restored=new ApprovalBroker();restored.configurePersistence(f,key);
      expect(restored.releaseClaim(req.subjectId,p.requestId)).toBeDefined();
      expect(()=>restored.claimCokaReleaseGrant(req.subjectId,p.requestId,req)).toThrow("MISMATCH");
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
  it("retains actual prior release dispatch evidence without fabricating approval authority",()=>{
    const dir=mkdtempSync(path.join(tmpdir(),"release-evidence-"));
    try {
      const f=path.join(dir,"state.json"),key="synthetic-audit-key";
      const job={task:"coka.release",projectId:"connector",subjectId:req.subjectId,backend:"agentcore.antigravity",
        requestId:"transport-1",status:"failed",issuedAt:Date.now()-20,completedAt:Date.now(),
        planId:req.planId,planSha256:req.planSha256,result:{testsPassed:false},
        cokaReleaseApproval:{grantId:"grant-1",approvalRequestId:"lost-request",subjectId:req.subjectId,
          action:"deploy",tag:req.planId,fingerprint:req.planSha256,batch:"b".repeat(64),handoffSha256:"c".repeat(64),expiresAt:Date.now()+1000}} as unknown as AgentCoreJob;
      const b=new ApprovalBroker();b.configurePersistence(f,key);b.retainReleaseExecutionEvidence(job);
      const restored=new ApprovalBroker();restored.configurePersistence(f,key);
      expect(restored.releaseExecutionEvidence(req.subjectId,"lost-request")?.status).toBe("failed");
      expect(restored.releaseExecutionEvidence("other","lost-request")).toBeUndefined();
      expect(restored.getPending("lost-request")).toBeUndefined();
      expect(restored.getGrant("grant-1")).toBeUndefined();
      expect(restored.activeGrants()).toHaveLength(0);
      expect(restored.releaseEvidenceForScope(req.subjectId,req.planId!,req.planSha256!,"b".repeat(64),"c".repeat(64),"deploy")?.transportRequestId).toBe("transport-1");
      expect(()=>restored.retainReleaseExecutionEvidence({...job,requestId:"different"})).toThrow("CONFLICT");
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
  it("reports verified live catalog identity or unknown, never an invented staged tag",async()=>{
    expect(await liveServerIdentity(async()=>new Response(JSON.stringify({status:"ok",engine:"coka-next",serverVersion:"1.2.0",buildTag:"r-"+"a".repeat(16)})))).toMatchObject({buildTag:"r-"+"a".repeat(16),liveIdentityVerified:true});
    expect(await liveServerIdentity(async()=>{throw Error("offline")})).toMatchObject({buildTag:"unknown",liveIdentityVerified:false});
  });
  it("does not inherit synthetic control-plane environment variables into operational child",async()=>{
    vi.stubEnv("MCP_TEST_SYNTHETIC_SECRET","fixture-not-a-secret");
    const config=loadRuntimeConfig({MCP_AUTH_TOKEN:"fixture"},process.cwd());
    const service=createRuntimeServices(config);
    try {
      const id=service.processManager.start({executable:process.execPath,args:["-e","process.stdout.write(JSON.stringify({control:!!process.env.MCP_TEST_SYNTHETIC_SECRET,ordinary:process.env.FIXTURE_NORMAL}))"],cwd:process.cwd(),commandForDisplay:"synthetic fixture",env:{FIXTURE_NORMAL:"allowed"}});
      await service.processManager.waitForExit(id,2000);
      expect(JSON.parse((await service.processManager.read(id)).stdout)).toEqual({control:false,ordinary:"allowed"});
    }finally{await service.processManager.shutdown();vi.unstubAllEnvs();}
  });
});
