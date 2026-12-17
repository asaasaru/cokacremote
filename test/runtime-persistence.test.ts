import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";
import { ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import { createRuntimeServices } from "../extensions/runtime/index.js";

describe("operational approval persistence boundary", () => {
  it("rejects memory-only startup when native approval is enabled", () => {
    const config = loadConfig({ MCP_AUTH_TOKEN: "synthetic", MCP_APPROVAL_NATIVE: "true" }, tmpdir());
    expect(() => createRuntimeServices(config)).toThrow("APPROVAL_PERSISTENCE_REQUIRED");
  });
  it("restores a signed prior approval without issuing a new approval", () => {
    const dir = mkdtempSync(path.join(tmpdir(),"runtime-approval-"));
    try {
      const state = path.join(dir,"broker.json.approvals");
      const key = "synthetic-test-key-for-persistence-only";
      const keyFile = path.join(dir,"key");
      writeFileSync(keyFile,key,{mode:0o600});
      const prior = new ApprovalBroker();
      prior.configurePersistence(state,key);
      const pending = prior.requestApproval({capability:"workspace.write",subjectId:"synthetic-user",providerLabel:"test",projectId:"test",path:"test.txt"});
      const config = loadConfig({MCP_AUTH_TOKEN:"synthetic",MCP_APPROVAL_NATIVE:"true",MCP_APPROVAL_STATE_FILE:state,MCP_APPROVAL_STATE_KEY_FILE:keyFile},dir);
      const restored = createRuntimeServices(config);
      expect(restored.approvalBroker?.getPending(pending.requestId)?.request.subjectId).toBe("synthetic-user");
      writeFileSync(keyFile,"wrong-key",{mode:0o600});
      expect(()=>createRuntimeServices(config)).toThrow("integrity");
      expect(()=>createRuntimeServices({...config,approvalStateFile:path.join(dir,"missing")})).toThrow("APPROVAL_STATE_MISSING");
    } finally {rmSync(dir,{recursive:true,force:true});}
  });
});

describe("historical scope compatibility without authorization", () => {
  it("preserves signed expired legacy digests, refuses active mismatches, and never reactivates history", async () => {
    const { createHmac } = await import("node:crypto");
    const { readFileSync } = await import("node:fs");
    const dir = mkdtempSync(path.join(tmpdir(),"runtime-history-"));
    try {
      const file=path.join(dir,"approvals.json"), key="synthetic-legacy-integrity-key";
      const prior=new ApprovalBroker();prior.configurePersistence(file,key);
      const pending=prior.requestApproval({capability:"workspace.write",subjectId:"synthetic-user",providerLabel:"test",projectId:"test",path:"test.txt"});
      const grant=prior.approveFromTrustedChannel(pending.requestId,{approvedBy:"operator",approvalChannel:"operator-cli",subjectId:"synthetic-user",projectId:"test",capabilities:["workspace.write"],ttlMs:60_000,maxUses:5});
      const state=JSON.parse(JSON.parse(readFileSync(file,"utf8")).payload);
      state.grants[0].scopeDigest="a".repeat(64);
      const write=()=>{const payload=JSON.stringify(state);writeFileSync(file,JSON.stringify({payload,mac:createHmac("sha256",key).update(payload).digest("hex")}),{mode:0o600});};
      write();expect(()=>new ApprovalBroker().configurePersistence(file,key)).toThrow("Invalid persisted active approval scope");
      state.grants[0].expiresAt=Date.now()-1;write();
      const broker=new ApprovalBroker();broker.configurePersistence(file,key);
      expect(broker.historicalExpiredGrantCount()).toBe(1);
      expect(broker.getStatusDetails(pending.requestId)?.grantStatus).toBe("expired");
      expect(broker.getStatusDetails(pending.requestId)?.remainingUses).toBe(0);
      expect(broker.getGrant(grant.grantId)).toBeUndefined();
      expect(broker.activeGrants()).toEqual([]);
      broker.persist();const again=new ApprovalBroker();again.configurePersistence(file,key);
      expect(again.getStatusDetails(pending.requestId)?.grantStatus).toBe("expired");
      expect(again.historicalExpiredGrantCount()).toBe(1);
      expect(again.getGrant(grant.grantId)).toBeUndefined();
      expect(JSON.parse(JSON.parse(readFileSync(file,"utf8")).payload).grants[0].scopeDigest).toBe("a".repeat(64));
    }finally{rmSync(dir,{recursive:true,force:true});}
  });
});
