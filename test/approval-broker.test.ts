import { describe, expect, it, vi } from "vitest";
import { describeApprovalRequest, ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import { grantMatches } from "../extensions/runtime/capability-policy.js";
import type { CapabilityRequest } from "../extensions/runtime/capability-policy.js";
const request: CapabilityRequest = { capability: "workspace.write", subjectId: "user", providerLabel: "codex", projectId: "project", path: "target.txt" };

describe("committed approval event notification", () => {
  it("recovers a committed unacknowledged approval when a handler is attached after restart", async () => {
    const {mkdtempSync,rmSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const path = await import("node:path");
    const dir = mkdtempSync(path.join(tmpdir(),"approval-wake-restart-"));
    try {
      const state = path.join(dir,"approvals.json");
      const broker = new ApprovalBroker();
      broker.configurePersistence(state,"synthetic-test-integrity-key");
      const pending = broker.requestApproval(request);
      broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:5});
      const recovered = new ApprovalBroker();
      const seen: string[] = [];
      recovered.configurePersistence(state,"synthetic-test-integrity-key");
      recovered.setApprovalNoticeHandler(async (_subject,event) => {seen.push(event.eventId);});
      await Promise.resolve();
      expect(seen).toEqual([pending.requestId+":approved"]);
      recovered.persist();
      await Promise.resolve();
      expect(seen).toHaveLength(1);
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
  it("wakes only after persistence, once per decision, and never for a denial", async () => {
    const {mkdtempSync,readFileSync,rmSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const path = await import("node:path");
    const dir = mkdtempSync(path.join(tmpdir(),"approval-notice-"));
    try {
      const state = path.join(dir,"approvals.json");
      const broker = new ApprovalBroker();
      const seen: string[] = [];
      broker.configurePersistence(state,"synthetic-test-integrity-key");
      broker.setApprovalNoticeHandler(async (subject,event) => {
        const saved = JSON.parse(JSON.parse(readFileSync(state,"utf8")).payload);
        expect(saved.pending.find((p:{requestId:string})=>p.requestId===event.requestId).status).toBe("approved");
        expect(subject).toBe("user");
        seen.push(event.eventId);
      });
      const pending = broker.requestApproval(request);
      expect(seen).toEqual([]);
      broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:10000,maxUses:5});
      await Promise.resolve();
      expect(seen).toEqual([pending.requestId+":approved"]);
      broker.persist();
      const denied = broker.requestApproval({...request,path:"other"});
      broker.denyFromTrustedChannel(denied.requestId);
      await Promise.resolve();
      expect(seen).toEqual([pending.requestId+":approved"]);
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
});

describe("durable wake retry (2026-12-04 17:25:41 regression)", () => {
  it("retries a failed wake notice and marks it delivered only after success", async () => {
    vi.useFakeTimers();
    const {mkdtempSync,rmSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const path = await import("node:path");
    const dir = mkdtempSync(path.join(tmpdir(),"approval-wake-retry-"));
    try {
      const state = path.join(dir,"approvals.json");
      const broker = new ApprovalBroker();
      broker.configurePersistence(state,"synthetic-test-integrity-key");
      let attempts = 0;
      broker.setApprovalNoticeHandler(async () => {
        attempts += 1;
        if (attempts === 1) throw new Error("transport down");
      });
      const pending = broker.requestApproval(request);
      broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:5});
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(1);
      // A persist before the backoff elapses must not re-fire the handler.
      broker.persist();
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(1);
      await vi.advanceTimersByTimeAsync(5000);
      expect(attempts).toBe(2);
      broker.persist();
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(2);
    } finally {
      rmSync(dir,{recursive:true,force:true});
      vi.useRealTimers();
    }
  });
  it("never marks a permanently failing notice delivered", async () => {
    vi.useFakeTimers();
    const {mkdtempSync,rmSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const path = await import("node:path");
    const dir = mkdtempSync(path.join(tmpdir(),"approval-wake-fail-"));
    try {
      const state = path.join(dir,"approvals.json");
      const broker = new ApprovalBroker();
      broker.configurePersistence(state,"synthetic-test-integrity-key");
      let attempts = 0;
      broker.setApprovalNoticeHandler(async () => { attempts += 1; throw new Error("transport down"); });
      const pending = broker.requestApproval(request);
      broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:5});
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(1);
      await vi.advanceTimersByTimeAsync(5000);
      expect(attempts).toBe(2);
      await vi.advanceTimersByTimeAsync(15000);
      expect(attempts).toBe(3);
      // Still unacknowledged: a later publish pass retries again.
      broker.persist();
      await vi.advanceTimersByTimeAsync(0);
      expect(attempts).toBe(3);
    } finally {
      rmSync(dir,{recursive:true,force:true});
      vi.useRealTimers();
    }
  });
});

describe("historical approval ledger", () => {
  it("retains distinct requests, use deltas, ACK and continuation across restart and delivery expiration", async () => {
    const {mkdtempSync,rmSync}=await import("node:fs");
    const {tmpdir}=await import("node:os");
    const path=await import("node:path");
    const dir=mkdtempSync(path.join(tmpdir(),"approval-history-"));
    try {
      const state=path.join(dir,"approvals.json");
      const key="synthetic-audit-key";
      const broker=new ApprovalBroker();
      const now=Date.now();
      broker.configurePersistence(state,key);
      const a=broker.requestApproval(request,now);
      const b=broker.requestApproval({...request,path:"other"},now+1);
      const grant=broker.approveFromTrustedChannel(a.requestId,{
        approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:"user",
        projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:3},now+2);
      const proof=broker.findVerifiedOtpProof({subjectId:"user",projectId:"project",capability:"workspace.write",path:"target.txt"},now+3)!;
      expect(proof).toBeDefined();
      expect(broker.consumeOtpProof(proof.proofId,now+3)).toBe(true);
      grant.uses+=1;broker.persist(now+4);
      grant.uses+=1;broker.persist(now+5);
      broker.persist(now+6);
      broker.denyFromTrustedChannel(b.requestId,now+7);
      broker.acknowledgeDelivery("user",a.requestId,a.requestId+":approved",now+8);
      const digest=broker.nativeContinuation("user",a.requestId)!.actionDigest;
      expect(broker.claimNativeContinuation("user",a.requestId,digest)).toBe(true);
      broker.recordNativeContinuation("user",a.requestId,digest,"dispatched","fixture-transport");
      const recovered=new ApprovalBroker();
      recovered.configurePersistence(state,key);
      const later=now+8*86400000;
      recovered.pruneExpired(later);recovered.persist(later);
      expect(recovered.deliveryEvents("user",a.requestId,true,100,later)).toEqual([]);
      const history=recovered.approvalHistory("user",undefined,100,later);
      expect(history.map(x=>x.requestId)).toEqual([b.requestId,a.requestId]);
      expect(recovered.approvalHistory("other")).toEqual([]);
      expect(()=>recovered.approvalHistory("other",a.requestId)).toThrow("Unknown approval request");
      const row=recovered.approvalHistory("user",a.requestId,100,later)[0]!;
      expect(row).toMatchObject({grantUses:2,proofUses:1,activeDeliveryWindow:false,
        usageAudit:{baselineGrantUses:0,baselineProofUses:0,grantUses:2,proofUses:1,
          observations:[{kind:"otp_proof",fromUses:0,toUses:1},{kind:"grant",fromUses:0,toUses:1},{kind:"grant",fromUses:1,toUses:2}]},
        deliveryHistory:[{eventId:a.requestId+":approved",acknowledgedAt:now+8}],
        continuation:{transportRequestId:"fixture-transport",outcome:"dispatched"}});
      expect(JSON.stringify(row)).not.toContain(proof.proofId);
      expect(recovered.claimNativeContinuation("user",a.requestId,digest)).toBe(false);
    } finally {rmSync(dir,{recursive:true,force:true});}
  });

  it("recovers approval notification after the held action exhausts the grant", async () => {
    const {mkdtempSync,rmSync}=await import("node:fs");
    const {tmpdir}=await import("node:os");
    const path=await import("node:path");
    const dir=mkdtempSync(path.join(tmpdir(),"approval-exhausted-wake-"));
    try {
      const state=path.join(dir,"approvals.json");
      const broker=new ApprovalBroker();broker.configurePersistence(state,"synthetic-key");
      const a=broker.requestApproval(request);
      const grant=broker.approveFromTrustedChannel(a.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",
        subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:1});
      grant.uses=1;broker.persist();
      const recovered=new ApprovalBroker();recovered.configurePersistence(state,"synthetic-key");
      const events:string[]=[];
      recovered.setApprovalNoticeHandler(async(_owner,event)=>{events.push(event.eventId)});
      await Promise.resolve();
      expect(events).toEqual([a.requestId+":approved"]);
      expect(recovered.getStatusDetails(a.requestId)?.grantStatus).toBe("exhausted");
      expect(recovered.claimNativeContinuation("user",a.requestId,recovered.nativeContinuation("user",a.requestId)!.actionDigest)).toBe(false);
    } finally {rmSync(dir,{recursive:true,force:true});}
  });
});

describe("native continuation registration", () => {
  it("registers the continuation at approval creation and claims it only once when approved", () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    const continuation = broker.nativeContinuation("user", pending.requestId);
    expect(continuation?.actionDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(broker.claimNativeContinuation("user", pending.requestId, continuation!.actionDigest)).toBe(false);
    broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"user",projectId:"project",capabilities:["workspace.write"],ttlMs:60000,maxUses:5});
    expect(broker.claimNativeContinuation("user", pending.requestId, continuation!.actionDigest)).toBe(true);
    expect(broker.claimNativeContinuation("user", pending.requestId, continuation!.actionDigest)).toBe(false);
  });
  it("backfills continuations for pendings created before registration existed", async () => {
    const {mkdtempSync,rmSync,writeFileSync} = await import("node:fs");
    const {tmpdir} = await import("node:os");
    const path = await import("node:path");
    const dir = mkdtempSync(path.join(tmpdir(),"approval-wake-backfill-"));
    try {
      const state = path.join(dir,"approvals.json");
      const broker = new ApprovalBroker();
      broker.configurePersistence(state,"synthetic-test-integrity-key");
      const pending = broker.requestApproval(request);
      // Simulate a pre-fix persisted state: strip the continuation, reload.
      const {createHmac} = await import("node:crypto");
      const envelope = JSON.parse(JSON.parse((await import("node:fs")).readFileSync(state,"utf8")).payload);
      const stored = envelope.pending.find((p:{requestId:string})=>p.requestId===pending.requestId);
      delete stored.nativeContinuation;
      const payload = JSON.stringify(envelope);
      const mac = createHmac("sha256","synthetic-test-integrity-key").update(payload).digest("hex");
      writeFileSync(state, JSON.stringify({payload,mac}));
      const recovered = new ApprovalBroker();
      recovered.configurePersistence(state,"synthetic-test-integrity-key");
      expect(recovered.nativeContinuation("user", pending.requestId)?.actionDigest).toMatch(/^[a-f0-9]{64}$/);
    } finally { rmSync(dir,{recursive:true,force:true}); }
  });
});

describe("pending approval reuse", () => {
  it("allows five hours for a new pending decision without extending on reuse", () => {
    const broker = new ApprovalBroker();
    const now = 1000000;
    const pending = broker.requestApproval(request, now);
    const deadline = now + 5 * 60 * 60_000;
    expect(pending.expiresAt).toBe(deadline);
    expect(broker.requestApproval(request, now + 4 * 60 * 60_000).expiresAt).toBe(deadline);
    expect(broker.listPending(deadline - 1).map(x => x.requestId)).toContain(pending.requestId);
    expect(broker.listPending(deadline)).toHaveLength(0);
  });
  it("reuses identical requests without extending expiration", () => {
    const broker = new ApprovalBroker(100);
    const first = broker.requestApproval(request, 10);
    const second = broker.requestApproval({ ...request }, 20);
    expect(second.requestId).toBe(first.requestId);
    expect(second.expiresAt).toBe(110);
  });
  it("separates every changed request field", () => {
    const broker = new ApprovalBroker();
    const first = broker.requestApproval(request, 10);
    for (const change of [{subjectId:"other"}, {projectId:"other"}, {providerLabel:"gemini" as const}, {path:"other"}, {resource:"other"}, {networkTarget:"other"}, {command:{executable:"echo",args:["one"]}}]) {
      expect(broker.requestApproval({...request,...change}, 20).requestId).not.toBe(first.requestId);
    }
  });
  it("ignores changes to display-only rationale", () => {
    const broker = new ApprovalBroker(100);
    const first = broker.requestApproval({ ...request, reason: "first" }, 10);
    const second = broker.requestApproval({ ...request, reason: "rephrased" }, 20);
    expect(second.requestId).toBe(first.requestId);
    expect(second.expiresAt).toBe(110);
    expect(broker.listPending(21)).toHaveLength(1);
  });
  it("reuses a request created by the capability tool when the workflow tool adds internal routing metadata", () => {
    const broker = new ApprovalBroker();
    const scope: CapabilityRequest = {
      ...request, capability: "host.read", task: "project.read", workflowId: "wf-same",
      planId: "plan.md", planSha256: "a".repeat(64), path: "/fixture", writeTargets: ["target.txt"],
    };
    const first = broker.requestApproval(scope, 10);
    expect(broker.requestApproval({ ...scope, workflowRootScope: true }, 20).requestId).toBe(first.requestId);
  });
  it("does not reuse expired or denied requests", () => {
    const broker = new ApprovalBroker(100);
    const first = broker.requestApproval(request, 10);
    expect(broker.requestApproval(request, 110).requestId).not.toBe(first.requestId);
    const next = broker.requestApproval(request, 120);
    broker.denyFromTrustedChannel(next.requestId);
    expect(broker.requestApproval(request, 130).requestId).not.toBe(next.requestId);
  });
  it("does not reuse approved requests", () => {
    const broker = new ApprovalBroker(100);
    const first = broker.requestApproval(request, 10);
    broker.approveFromTrustedChannel(first.requestId, {approvedBy:"operator", approvalChannel:"operator-cli",subjectId:"user",projectId:"project", capabilities:["workspace.write"],ttlMs:100,maxUses:1},20);
    expect(broker.requestApproval(request, 30).requestId).not.toBe(first.requestId);
  });
  it("owns a copy of request data", () => {
    const broker = new ApprovalBroker();
    const mutable = {...request, command:{executable:"echo",args:["one"]}};
    const first = broker.requestApproval(mutable, 10);
    mutable.command.args[0] = "two";
    expect(first.request.command?.args).toEqual(["one"]);
    expect(broker.requestApproval(mutable, 20).requestId).not.toBe(first.requestId);
  });
});

describe("automatic Native grant reuse boundaries", () => {
  const request: CapabilityRequest = {capability:"host.exec",subjectId:"s",projectId:"p",profileId:"coka-base",
    path:"/fixture",task:"project.exec",command:{executable:"tool",args:["--version"]}};
  const query={subjectId:"s",projectId:"p",capability:"host.exec" as const,path:"/fixture",command:{executable:"tool",args:["--version"]}};
  function approved(broker:ApprovalBroker,scope:CapabilityRequest) {
    const pending=broker.requestApproval(scope,1000);
    const grant=broker.approveFromTrustedChannel(pending.requestId,{
      approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:"s",projectId:"p",
      capabilities:["host.exec"],paths:["/fixture"],commandSpecs:[{executable:"tool",args:["--version"]}],
      ttlMs:10000,maxUses:5,
    },1000);
    return {pending,grant};
  }
  it("does not reuse workflow-bound approval as an unbound Native request",()=>{
    const broker=new ApprovalBroker();
    approved(broker,{...request,workflowId:"wf",planId:"plan",planSha256:"a".repeat(64)});
    expect(broker.findActiveMatchingGrant(query,1001)).toBeUndefined();
  });
  it("skips altered grant scopes instead of reusing them",()=>{
    const broker=new ApprovalBroker();
    const {grant}=approved(broker,request);
    grant.paths=["/"];
    expect(broker.findActiveMatchingGrant(query,1001)).toBeUndefined();
  });
  it("does not reuse a grant without an explicit path and exact command",()=>{
    for (const missing of ["paths","commandSpecs"] as const) {
      const broker=new ApprovalBroker();
      const pending=broker.requestApproval(request,1000);
      broker.approveFromTrustedChannel(pending.requestId,{
        approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:"s",projectId:"p",
        capabilities:["host.exec"],paths:missing==="paths"?undefined:["/fixture"],
        commandSpecs:missing==="commandSpecs"?undefined:[{executable:"tool",args:["--version"]}],
        ttlMs:10000,maxUses:5,
      },1000);
      expect(broker.findActiveMatchingGrant(query,1001)).toBeUndefined();
    }
  });
  it("reuses only the matching unbound scope while it is valid",()=>{
    const broker=new ApprovalBroker();
    const {grant}=approved(broker,request);
    expect(broker.findActiveMatchingGrant(query,1001)?.grant.grantId).toBe(grant.grantId);
    expect(broker.findActiveMatchingGrant({...query,subjectId:"other"},1001)).toBeUndefined();
    expect(broker.findActiveMatchingGrant({...query,projectId:"other"},1001)).toBeUndefined();
    expect(broker.findActiveMatchingGrant({...query,command:{executable:"tool",args:["--help"]}},1001)).toBeUndefined();
    expect(broker.findActiveMatchingGrant(query,11000)).toBeUndefined();
  });
});

describe("Native approval target identity",()=>{
  const binding={deviceId:"mac",projectRoot:"/fixture",executable:"tool",executableSha256:"a".repeat(64),
    workerReleaseId:"release-1",workerManifestDigest:"b".repeat(64),serverPolicyDigest:"c".repeat(64)};
  const request={capability:"host.exec" as const,subjectId:"s",projectId:"p",profileId:"coka-base",
    path:"/fixture",task:"project.exec",command:{executable:"tool",args:["--version"]},nativeBinding:binding};
  it("binds human approval to the same device, binary, release and policy",()=>{
    const broker=new ApprovalBroker();
    const pending=broker.requestApproval(request,1000);
    for(const changed of [{deviceId:"other"},{executableSha256:"d".repeat(64)},{workerReleaseId:"release-2"},
      {workerManifestDigest:"e".repeat(64)},{serverPolicyDigest:"f".repeat(64)}]) {
      expect(broker.requestApproval({...request,nativeBinding:{...binding,...changed}},1001).requestId).not.toBe(pending.requestId);
    }
    const grant=broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"telegram-totp",
      subjectId:"s",projectId:"p",capabilities:["host.exec"],paths:["/fixture"],
      commandSpecs:[{executable:"tool",args:["--version"]}],ttlMs:10000,maxUses:5},1000);
    expect(grant.nativeBinding).toEqual(binding);
    expect(grantMatches(request,grant,1001,"coka-base")).toBe(true);
    expect(grantMatches({...request,nativeBinding:{...binding,deviceId:"other"}},grant,1001,"coka-base")).toBe(false);
    expect(grantMatches({...request,nativeBinding:undefined},grant,1001,"coka-base")).toBe(false);
  });
  it("rejects malformed or command-mismatched target bindings before approval",()=>{
    const broker=new ApprovalBroker();
    for (const changed of [{deviceId:""},{projectRoot:"../relative"},{executableSha256:"bad"},
      {workerManifestDigest:"BAD"},{serverPolicyDigest:""},{executable:"other"},{unexpected:"extra"}]) {
      expect(()=>broker.requestApproval({...request,nativeBinding:{...binding,...changed}},1000)).toThrow('invalid Native target binding');
    }
    expect(broker.listPending(1001)).toHaveLength(0);
  });
});

describe("verified OTP proof lifecycle and scope binding", () => {
  function fixture() {
    const broker=new ApprovalBroker();
    const scope={subjectId:"s",projectId:"p",profileId:"coka-base",workflowId:"wf-test",planId:"plan-test.md",planSha256:"a".repeat(64),path:"/tmp/a",writeTargets:["/tmp/a"]};
    const pending=broker.requestApproval({...scope,capability:"host.write"},1000);
    const grant=broker.approveFromTrustedChannel(pending.requestId,{...scope,approvedBy:"operator",approvalChannel:"telegram-totp",capabilities:["host.write"],paths:["/tmp/a"],ttlMs:10000,maxUses:2},1000);
    return {broker,grant,query:{...scope,capability:"host.write" as const}};
  }
  it("requires all CPAA bindings and refuses widened targets",()=>{
    const {broker,query}=fixture();
    expect(broker.findVerifiedOtpProof(query,1000)).toBeDefined();
    for(const change of [{profileId:undefined},{workflowId:undefined},{planId:undefined},{planSha256:undefined},{planSha256:"b".repeat(64)},{writeTargets:["/tmp/other"]}])expect(broker.findVerifiedOtpProof({...query,...change},1000)).toBeUndefined();
  });
  it("consumes at most the approved proof uses and checks expiry",()=>{
    const {broker,query}=fixture();
    const proof=broker.findVerifiedOtpProof(query,1000)!;
    expect(broker.consumeOtpProof(proof.proofId,1000)).toBe(true);
    expect(broker.consumeOtpProof(proof.proofId,1000)).toBe(true);
    expect(broker.consumeOtpProof(proof.proofId,1000)).toBe(false);
    expect(broker.findVerifiedOtpProof(query,1000)).toBeUndefined();
    const next=fixture();
    expect(next.broker.consumeOtpProof(next.broker.findVerifiedOtpProof(next.query,1000)!.proofId,12000)).toBe(false);
  });
  it("never promotes an ordinary OTP grant into workflow approval",()=>{
    const {query}=fixture();
    const broker=new ApprovalBroker();
    const pending=broker.requestApproval({capability:"host.write",subjectId:query.subjectId,projectId:query.projectId,path:query.path},1000);
    broker.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:query.subjectId,projectId:query.projectId,capabilities:["host.write"],paths:[query.path],ttlMs:10000,maxUses:1},1000);
    expect(broker.findVerifiedOtpProof(query,1000)).toBeUndefined();
  });
});

describe("approval delivery outbox", () => {
  const approveInput = {approvedBy:"operator", approvalChannel:"operator-cli" as const, subjectId:"user", projectId:"project", capabilities:["workspace.write" as const], ttlMs:60000, maxUses:2};
  it("publishes an approved event the owner can read and acknowledge exactly once", () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    broker.approveFromTrustedChannel(pending.requestId, approveInput);
    const events = broker.deliveryEvents("user", pending.requestId);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({eventId: `${pending.requestId}:approved`, type: "approved", requestId: pending.requestId, projectId: "project"});
    expect(broker.deliveryEvents("other", undefined)).toHaveLength(0);
    const eventId = events[0]!.eventId;
    const acked = broker.acknowledgeDelivery("user", pending.requestId, eventId);
    expect(acked.acknowledgedAt).toBeDefined();
    expect(broker.deliveryEvents("user", pending.requestId)).toHaveLength(0);
    expect(broker.deliveryEvents("user", pending.requestId, true)).toHaveLength(1);
    expect(broker.acknowledgeDelivery("user", pending.requestId, eventId).acknowledgedAt).toBe(acked.acknowledgedAt);
  });
  it("publishes denied and expired events", () => {
    const broker = new ApprovalBroker();
    const denied = broker.requestApproval(request);
    broker.denyFromTrustedChannel(denied.requestId);
    expect(broker.deliveryEvents("user", denied.requestId).map(e => e.type)).toEqual(["denied"]);
    const short = new ApprovalBroker(50);
    const expiring = short.requestApproval(request, 1000);
    expect(short.deliveryEvents("user", expiring.requestId, false, 100, 2000).map(e => e.type)).toEqual(["request_expired"]);
  });
  it("waitForApproval returns at once for a decided request and times out for a pending one", async () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    const timedOut = await broker.waitForApproval("user", pending.requestId, 0);
    expect(timedOut).toMatchObject({status: "pending", timedOut: true, events: []});
    broker.approveFromTrustedChannel(pending.requestId, approveInput);
    const decided = await broker.waitForApproval("user", pending.requestId, 0);
    expect(decided.status).toBe("approved");
    expect(decided.timedOut).toBe(false);
    expect(decided.events.map(e => e.type)).toEqual(["approved"]);
    await expect(broker.waitForApproval("other", pending.requestId, 0)).rejects.toThrow("Unknown approval request");
  });
  it("binds a native continuation only while pending and exposes it after approval", () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    // requestApproval registers the continuation from the request itself,
    // so a later manual registration of a different digest is rejected.
    const registered = broker.nativeContinuation("user", pending.requestId);
    expect(registered?.actionDigest).toMatch(/^[a-f0-9]{64}$/);
    expect(broker.registerNativeContinuation("user", pending.requestId, "b".repeat(64))).toBe(false);
    const digest = registered!.actionDigest;
    expect(broker.nativeContinuation("user", pending.requestId)).toEqual({actionDigest: digest});
    broker.approveFromTrustedChannel(pending.requestId, approveInput);
    expect(broker.claimNativeContinuation("user", pending.requestId, digest)).toBe(true);
    expect(broker.nativeContinuation("user", pending.requestId)?.claimedAt).toBeDefined();
    broker.recordNativeContinuation("user", pending.requestId, digest, "dispatched", "11111111-1111-4111-8111-111111111111");
    expect(broker.nativeContinuation("user", pending.requestId)).toMatchObject({outcome: "dispatched"});
  });
});

describe("OTP authority cannot lose its bindings", () => {
  it("rejects omitted bindings and revoked backing grants", () => {
    const broker = new ApprovalBroker();
    const req = broker.requestApproval({capability:"host.write",subjectId:"s",projectId:"p",profileId:"coka-base",workflowId:"wf-a",planId:"plan-a",planSha256:"a".repeat(64),path:"/tmp/a"});
    const grant = broker.approveFromTrustedChannel(req.requestId,{approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:"s",projectId:"p",capabilities:["host.write"],paths:["/tmp/a"],ttlMs:3600000,maxUses:100});
    const query={subjectId:"s",projectId:"p",profileId:"coka-base",workflowId:"wf-a",planId:"plan-a",planSha256:"a".repeat(64),capability:"host.write" as const,path:"/tmp/a"};
    expect(broker.findVerifiedOtpProof({...query,workflowId:undefined})).toBeUndefined();
    expect(broker.findVerifiedOtpProof({...query,planSha256:undefined})).toBeUndefined();
    expect(broker.findVerifiedOtpProof(query)).toBeDefined();
    broker.revokeFromTrustedChannel(grant.grantId);
    expect(broker.findVerifiedOtpProof(query)).toBeUndefined();
  });
});

describe("automatic Native grant reuse project identity (B1)", () => {
  const scopedRequest: CapabilityRequest = {capability:"host.exec",subjectId:"s",projectId:"my-project",profileId:"coka-base",
    path:"/fixture",task:"project.exec",command:{executable:"tool",args:["--version"]}};
  it("does not reuse a grant whose projectId only matches after slug normalisation", () => {
    const broker=new ApprovalBroker();
    const pending=broker.requestApproval(scopedRequest,1000);
    const grant=broker.approveFromTrustedChannel(pending.requestId,{
      approvedBy:"operator",approvalChannel:"telegram-totp",subjectId:"s",projectId:"my-project",
      capabilities:["host.exec"],paths:["/fixture"],commandSpecs:[{executable:"tool",args:["--version"]}],
      ttlMs:10000,maxUses:5,
    },1000);
    const base={subjectId:"s",capability:"host.exec" as const,path:"/fixture",command:{executable:"tool",args:["--version"]}};
    // "my_project" and "myproject" slug-normalise to the same value as "my-project".
    expect(broker.findActiveMatchingGrant({...base,projectId:"my_project"},1001)).toBeUndefined();
    expect(broker.findActiveMatchingGrant({...base,projectId:"myproject"},1001)).toBeUndefined();
    expect(broker.findActiveMatchingGrant({...base,projectId:"my-project"},1001)?.grant.grantId).toBe(grant.grantId);
    // The documented case-folded alias of the same project still reuses.
    expect(broker.findActiveMatchingGrant({...base,projectId:"MY-PROJECT"},1001)?.grant.grantId).toBe(grant.grantId);
  });
});

describe("approval request display fields", () => {
  it("derives requester label, title and summary from provider and reason", () => {
    const display = describeApprovalRequest({ ...request, reason: "위젯 표시를 고칩니다. 상세 내용은 뒤에 있습니다." });
    expect(display.requesterLabel).toBe("Codex");
    expect(display.title).toBe("위젯 표시를 고칩니다.");
    expect(display.summary).toContain("위젯 표시를 고칩니다");
  });
  it("falls back to scope-derived title and summary when no reason is given", () => {
    const display = describeApprovalRequest(request);
    expect(display.title).toContain("project");
    expect(display.summary).toContain("workspace.write");
    expect(display.requesterLabel.length).toBeGreaterThan(0);
  });
  it("stores derived display fields on the pending request at admission", () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval({ ...request, path: "display-fields.txt" });
    expect(pending.request.title).toBeTruthy();
    expect(pending.request.summary).toBeTruthy();
    expect(pending.request.requesterLabel).toBe("Codex");
  });
  it("replaces old generic Native purpose with project and exact executable context", () => {
    const generic = "Non-allowlisted executable requires human OTP grant; resubmit explicitly with approvalRequestId.";
    const display = describeApprovalRequest({ capability:"host.exec", subjectId:"fixture", projectId:"connector",
      command:{executable:"docker",args:["version"]}, title:generic, summary:generic, reason:generic });
    expect(display.title).toContain("connector");
    expect(display.title).toContain("docker");
    expect(display.summary).toContain("docker");
    expect(display.summary).not.toContain("resubmit");
  });
  it("uses registered account display label and explicit task title without changing scope", () => {
    const broker = new ApprovalBroker();
    broker.setRequesterLabelResolver(subject => subject === request.subjectId ? "등록 Codex" : undefined);
    const original = {...request, title:"공용 Plan 검증", reason:"정확한 파일 변경"};
    const pending = broker.requestApproval(original);
    expect(pending.request.requesterLabel).toBe("등록 Codex");
    expect(pending.request.title).toBe("공용 Plan 검증");
    expect(pending.request.subjectId).toBe(request.subjectId);
    expect(broker.pendingScopeDigest(pending.request)).toBe(broker.pendingScopeDigest(original));
    expect(broker.requestApproval({...original,title:"표시 제목만 변경"}).requestId).toBe(pending.requestId);
  });
  it("never exposes a bare subject hash as the requester label", () => {
    const display = describeApprovalRequest({ capability: "host.exec", subjectId: "oauth:abcdef0123456789", projectId: "connector" });
    expect(display.requesterLabel).not.toContain("abcdef");
    expect(display.title.length).toBeGreaterThan(0);
    expect(display.summary.length).toBeGreaterThan(0);
  });
});
