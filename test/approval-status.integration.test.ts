import { describe, expect, it, vi } from "vitest";
import { mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerApprovalTools, type OwnerApprovalEvidenceSource } from "../extensions/runtime/approval-tools.js";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { actionDigest } from "../extensions/runtime/capability-ticket.js";
import { ownerApprovalSigningBytes, type OwnerApprovalRecord } from "../extensions/runtime/owner-approval-verifier.js";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";
import { randomUUID } from "node:crypto";
import { ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import type { CapabilityRequest } from "../extensions/runtime/capability-policy.js";
const request: CapabilityRequest = { capability: "workspace.write", subjectId: "owner", projectId: "test-project", path: "target.txt" };
function approved() {
  const broker = new ApprovalBroker(10);
  const pending = broker.requestApproval(request, 10);
  const grant = broker.approveFromTrustedChannel(pending.requestId, {
    approvedBy: "test-operator", approvalChannel: "operator-cli", subjectId: "owner", projectId: "test-project",
    capabilities: ["workspace.write"], ttlMs: 100, maxUses: 2,
  }, 15);
  return { broker, pending, grant };
}
describe("approval state guidance", () => {
  it("reports pending expiration at the deadline without modifying history", () => {
    const broker = new ApprovalBroker(10);
    const pending = broker.requestApproval(request, 10);
    expect(broker.getPending(pending.requestId, 20)?.status).toBe("expired");
    expect(pending.status).toBe("pending");
  });
  it("preserves approval history after request expiry while the grant is active", () => {
    const { broker, pending } = approved();
    expect(broker.getPending(pending.requestId, 30)?.status).toBe("approved");
    expect(broker.getStatusDetails(pending.requestId, 30)).toMatchObject({ status: "approved", grantStatus: "active", grantExpiresAt: 115, remainingUses: 2 });
  });
  it("reports expired grants separately from approved history", () => {
    const { broker, pending } = approved();
    expect(broker.getStatusDetails(pending.requestId, 115)).toMatchObject({ status: "approved", grantStatus: "expired", nextStep: "CHECK_EXECUTION_STATUS_FIRST" });
  });
  it("reports revoked and exhausted grants as unusable", () => {
    const first = approved(); first.broker.revokeFromTrustedChannel(first.grant.grantId, 30);
    expect(first.broker.getStatusDetails(first.pending.requestId, 30)?.grantStatus).toBe("revoked");
    const second = approved(); second.grant.uses = second.grant.maxUses;
    expect(second.broker.getStatusDetails(second.pending.requestId, 30)?.grantStatus).toBe("exhausted");
  });
  it("keeps diagnostic identity stable within one broker and distinct between brokers", () => {
    const first = new ApprovalBroker(); const second = new ApprovalBroker();
    expect(first.serverInstanceId).toMatch(/^[a-f0-9-]{36}$/);
    expect(first.serverInstanceId).not.toBe(second.serverInstanceId);
    expect(first.getStatusDetails("unknown")).toBeUndefined();
  });
});

type StatusResult = { isError?: boolean; structuredContent?: Record<string, unknown> };
type StatusHandler = (args: Record<string, unknown>, extra: {authInfo: {clientId: string}}) => Promise<StatusResult>;
function statusHandler(broker: ApprovalBroker, name = "approval_status", ownerEvidenceSource?: OwnerApprovalEvidenceSource): StatusHandler {
  const handlers = new Map<string, StatusHandler>();
  const server = { registerTool(name: string, _schema: unknown, handler: unknown) { handlers.set(name, handler as StatusHandler); } };
  registerApprovalTools(server as unknown as McpServer, loadConfig({ MCP_AUTH_TOKEN:"fixture-mcp-token",MCP_DEFAULT_CWD: "/tmp" }, "/tmp"), broker, undefined, ownerEvidenceSource);
  return handlers.get(name)!;
}
describe("fixed OTP chat continuation", () => {
  it("keeps the same button through owned status and wait without issuing a grant", async () => {
    const broker = new ApprovalBroker(); broker.otpEnabled = true;
    const pending = broker.requestApproval(request);
    const scopeDigest = broker.pendingScopeDigest(request);
    const first = broker.getStatusDetails(pending.requestId)?.chatContinuation;
    expect(first).toMatchObject({version:1,kind:"CHECK_EXISTING_OTP",label:"OTP 승인 완료",requestId:pending.requestId,scopeDigest,render:"button",authority:"none",requiresExternalOtp:true});
    expect(first?.message).toContain(pending.requestId);
    expect(first?.message).toContain(scopeDigest);
    const owner = {authInfo:{clientId:"owner"}};
    const status = await statusHandler(broker)({requestId:pending.requestId},owner);
    const wait = await statusHandler(broker,"approval_wait")({requestId:pending.requestId,waitMs:0},owner);
    expect(status.structuredContent?.chatContinuation).toEqual(first);
    expect(wait.structuredContent?.chatContinuation).toEqual(first);
    expect(status.structuredContent?.approvalReview).toMatchObject({inlineDecisionAvailable:false,reviewOnly:true});
    expect(broker.activeGrants()).toHaveLength(0);
    const foreign = await statusHandler(broker)({requestId:pending.requestId},{authInfo:{clientId:"other"}});
    expect(foreign.structuredContent?.chatContinuation).toBeUndefined();
  });
  it("omits the OTP button on non-OTP, web-plan, approved and expired states", () => {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    expect(broker.getStatusDetails(pending.requestId)?.chatContinuation).toBeUndefined();
    broker.otpEnabled = true;
    broker.setWebPlanApprovalEligibility(()=>true);
    expect(broker.getStatusDetails(pending.requestId)?.chatContinuation).toBeUndefined();
    broker.setWebPlanApprovalEligibility(()=>false);
    expect(broker.getStatusDetails(pending.requestId)?.chatContinuation).toBeDefined();
    expect(broker.getStatusDetails(pending.requestId,pending.expiresAt)?.chatContinuation).toBeUndefined();
    const settled = approved(); settled.broker.otpEnabled = true;
    expect(settled.broker.getStatusDetails(settled.pending.requestId,30)?.chatContinuation).toBeUndefined();
  });
});
describe("independent owner-signature evidence in owned approval status", () => {
  function fixture() {
    const broker = new ApprovalBroker();
    const pending = broker.requestApproval(request);
    const grant = broker.approveFromTrustedChannel(pending.requestId,{
      approvedBy:"synthetic-operator",approvalChannel:"operator-cli",subjectId:request.subjectId,
      projectId:request.projectId,capabilities:[request.capability],ttlMs:60000,maxUses:1,
    });
    const {publicKey,privateKey}=generateKeyPairSync("ed25519");
    const record:OwnerApprovalRecord={version:1,approvalId:pending.requestId,ownerKeyId:"synthetic-key",
      subjectId:request.subjectId,projectId:request.projectId,targetId:request.path!,
      scopeDigest:broker.pendingScopeDigest(pending.request),actionDigest:actionDigest(pending.request),
      issuedAt:grant.issuedAt,expiresAt:grant.expiresAt,maxUses:grant.maxUses};
    const signature=sign(null,ownerApprovalSigningBytes(record),privateKey).toString("base64url");
    const evidence={record,signature,pinnedOwner:{keyId:record.ownerKeyId,publicKey},
      ledger:{...record,status:"approved",revoked:false,uses:0}};
    return {broker,pending,grant,evidence,owner:{authInfo:{clientId:request.subjectId}}};
  }
  it("reports missing independent evidence even for an approved active OTP grant",async()=>{
    const x=fixture();
    const result=await statusHandler(x.broker)({requestId:x.pending.requestId},x.owner);
    expect(result.structuredContent).toMatchObject({status:"approved",grantStatus:"active",
      ownerApprovalEvidence:{decision:"DENY",reason:"OWNER_SIGNED_LEDGER_UNAVAILABLE",authority:"none"}});
    expect(x.grant.uses).toBe(0);
  });
  it("verifies independently supplied synthetic record against live broker, without grant consumption",async()=>{
    const x=fixture();
    const result=await statusHandler(x.broker,"approval_status",id=>id===x.pending.requestId?x.evidence:undefined)({requestId:x.pending.requestId},x.owner);
    expect(result.structuredContent?.ownerApprovalEvidence).toEqual({decision:"VERIFIED_FOR_REVIEW",
      approvalId:x.pending.requestId,remainingUses:1,authority:"none"});
    expect(x.grant.uses).toBe(0);
  });
  it("uses the configured operator-pinned file provider and current broker counter",async()=>{
    const x=fixture();
    const dir=realpathSync(mkdtempSync(path.join(tmpdir(),"coka-owner-status-")));
    try {
      const {publicKey,privateKey}=generateKeyPairSync("ed25519");
      const pin=createHash("sha256").update(publicKey.export({type:"spki",format:"der"})).digest("hex");
      vi.stubEnv("COKA_OWNER_APPROVAL_EVIDENCE_DIR",dir);
      vi.stubEnv("COKA_OWNER_APPROVAL_PUBLIC_KEY_SHA256",pin);
      writeFileSync(path.join(dir,"owner-public.pem"),publicKey.export({type:"spki",format:"pem"}),{mode:0o600});
      const handler=statusHandler(x.broker);
      const before=await handler({requestId:x.pending.requestId},x.owner);
      expect(before.structuredContent?.ownerApprovalEvidence).toMatchObject({decision:"DENY",reason:"OWNER_SIGNED_RECORD_UNAVAILABLE"});
      const draft=(before.structuredContent?.ownerApprovalSigningDraft as {record:OwnerApprovalRecord;authority:string});
      expect(draft).toMatchObject({authority:"none",record:{ownerKeyId:pin,approvalId:x.pending.requestId,
        subjectId:request.subjectId,scopeDigest:x.broker.pendingScopeDigest(x.pending.request)}});
      expect(draft.record.targetId).toBe(request.path);
      writeFileSync(path.join(dir,x.pending.requestId+".json"),JSON.stringify({record:draft.record,
        signature:sign(null,ownerApprovalSigningBytes(draft.record),privateKey).toString("base64url")}),{mode:0o600});
      const after=await handler({requestId:x.pending.requestId},x.owner);
      expect(after.structuredContent?.ownerApprovalEvidence).toMatchObject({decision:"VERIFIED_FOR_REVIEW",remainingUses:1,authority:"none"});
      expect(x.grant.uses).toBe(0);
      x.grant.uses=1;
      const consumed=await handler({requestId:x.pending.requestId},x.owner);
      expect(consumed.structuredContent?.ownerApprovalEvidence).toMatchObject({decision:"DENY",reason:"BROKER_APPROVAL_NOT_ACTIVE"});
      expect(consumed.structuredContent?.ownerApprovalSigningDraft).toBeUndefined();
    } finally {vi.unstubAllEnvs();rmSync(dir,{recursive:true,force:true});}
  });
  it("does not look up a foreign request or reveal independent evidence",async()=>{
    const x=fixture(); let reads=0;
    const result=await statusHandler(x.broker,"approval_status",()=>{reads++;return x.evidence})({requestId:x.pending.requestId},{authInfo:{clientId:"other"}});
    expect(result.isError).toBe(true);expect(reads).toBe(0);
  });
  it("rejects mismatched broker consumption counters",async()=>{
    const x=fixture();x.evidence.ledger.uses=1;
    const result=await statusHandler(x.broker,"approval_status",()=>x.evidence)({requestId:x.pending.requestId},x.owner);
    expect(result.structuredContent?.ownerApprovalEvidence).toMatchObject({decision:"DENY",reason:"BROKER_LEDGER_MISMATCH",authority:"none"});
  });
  it("rejects exhausted grants before external evidence is read",async()=>{
    const x=fixture();x.grant.uses=1;let reads=0;
    const result=await statusHandler(x.broker,"approval_status",()=>{reads++;return x.evidence})({requestId:x.pending.requestId},x.owner);
    expect(result.structuredContent?.ownerApprovalEvidence).toMatchObject({decision:"DENY",reason:"BROKER_APPROVAL_NOT_ACTIVE"});
    expect(reads).toBe(0);
  });
});
describe("authenticated approval status", () => {
  it("keeps legacy fields for an owned request", async () => {
    const broker = new ApprovalBroker(); const pending = broker.requestApproval(request);
    const result = await statusHandler(broker)({requestId:pending.requestId}, {authInfo:{clientId:"owner"}});
    expect(result.isError).not.toBe(true);
    expect(result.structuredContent).toMatchObject({requestId:pending.requestId,status:"pending",expiresAt:pending.expiresAt,serverInstanceId:broker.serverInstanceId,approvalReview:{projectId:"test-project",requestId:pending.requestId,scopeDigest:broker.pendingScopeDigest(request),reviewOnly:true,collapsedByDefault:true,inlineDecisionAvailable:false}});
    expect(broker.activeGrants()).toHaveLength(0);
  });
  it("returns review-only metadata without raw command arguments or authority",async()=>{
    const broker=new ApprovalBroker();
    const pending=broker.requestApproval({...request,title:"Plan review test",command:{executable:"fixture-tool",args:["sensitive-fixture-argument"]}});
    const result=await statusHandler(broker)({requestId:pending.requestId},{authInfo:{clientId:"owner"}});
    expect(result.structuredContent?.approvalReview).toMatchObject({title:"Plan review test",commandCount:1,executables:["fixture-tool"],reviewOnly:true,inlineDecisionAvailable:false});
    expect(JSON.stringify(result.structuredContent?.approvalReview)).not.toContain("sensitive-fixture-argument");
    expect(broker.activeGrants()).toHaveLength(0);
  });
  it("returns the same legacy error for foreign and absent requests", async () => {
    const broker = new ApprovalBroker(); const pending = broker.requestApproval(request); const handler = statusHandler(broker);
    const extra = {authInfo:{clientId:"different-owner"}};
    const foreign = await handler({requestId:pending.requestId}, extra);
    const absent = await handler({requestId:randomUUID()}, extra);
    expect(foreign).toEqual(absent); expect(foreign.isError).toBe(true);
  });
  it("does not leak foreign request existence with stale instance diagnostics", async () => {
    const broker = new ApprovalBroker(); const pending = broker.requestApproval(request); const handler = statusHandler(broker);
    const extra = {authInfo:{clientId:"different-owner"}}; const expectedServerInstanceId = randomUUID();
    const foreign = await handler({requestId:pending.requestId,expectedServerInstanceId}, extra);
    const absent = await handler({requestId:randomUUID(),expectedServerInstanceId}, extra);
    expect(foreign).toEqual(absent);
    expect(foreign.structuredContent).toMatchObject({status:"unavailable",reasonCode:"SERVER_INSTANCE_CHANGED",nextStep:"CHECK_EXECUTION_STATUS_FIRST"});
    for (const name of ["requestId","grantId","projectId","path"]) expect(foreign.structuredContent).not.toHaveProperty(name);
  });
  it("does not claim restart when the expected instance is current", async () => {
    const broker = new ApprovalBroker();
    const result = await statusHandler(broker)({requestId:randomUUID(),expectedServerInstanceId:broker.serverInstanceId}, {authInfo:{clientId:"owner"}});
    expect(result.structuredContent?.reasonCode).toBe("REQUEST_UNAVAILABLE");
  });
});
