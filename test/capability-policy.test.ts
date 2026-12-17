import { describe, expect, it } from "vitest";
import {
  CapabilityPolicyEngine,
  type CapabilityGrant,
  type CapabilityRequest,
} from "../extensions/runtime/capability-policy.js";
import {
  baseCokaProfile,
  cpaaCanaryProfile,
  pineTvautoProfile,
} from "../extensions/runtime/policy-profiles.js";

const CANARY_ROOT =
  "/Users/vicmac/DevMac/connector/agentcore-mac/agentcore-cpaa-canary-rootfix-20261004";
const TVAUTO_ROOT = "/Users/vicmac/DevMac/Biz/TVauto";

describe("CapabilityPolicyEngine profile boundaries and preview evaluation", () => {
  it("evaluatePreview does not consume grant uses, whereas evaluate consumes exactly one", () => {
    const grant: CapabilityGrant = {
      grantId: "test-grant-1",
      issuedBy: "human",
      approvalChannel: "telegram-totp",
      subjectId: "user-1",
      projectId: "connector",
      profileId: "coka-base",
      capabilities: ["host.write"],
      paths: ["/Users/vicmac/DevMac/connector"],
      issuedAt: 1000,
      expiresAt: 5000,
      maxUses: 2,
      uses: 0,
    };
    const request: CapabilityRequest = {
      capability: "host.write",
      subjectId: "user-1",
      projectId: "connector",
      profileId:"coka-base",
      path: "/Users/vicmac/DevMac/connector/test.txt",
    };

    const engine = new CapabilityPolicyEngine(baseCokaProfile, [grant]);

    // Query via preview: uses must remain 0
    const preview1 = engine.evaluatePreview(request, 2000);
    expect(preview1.decision).toBe("ALLOW");
    expect(grant.uses).toBe(0);
    expect(preview1.remainingUses).toBe(2);

    const preview2 = engine.evaluatePreview(request, 2000);
    expect(preview2.decision).toBe("ALLOW");
    expect(grant.uses).toBe(0);

    // Now evaluate: consumes one use
    const exec1 = engine.evaluate(request, 2000);
    expect(exec1.decision).toBe("ALLOW");
    expect(grant.uses).toBe(1);
    expect(exec1.remainingUses).toBe(1);

    // Second evaluation: consumes remaining use
    const exec2 = engine.evaluate(request, 2000);
    expect(exec2.decision).toBe("ALLOW");
    expect(grant.uses).toBe(2);
    expect(exec2.remainingUses).toBe(0);

    // Third evaluation: exhausted
    const exec3 = engine.evaluate(request, 2000);
    expect(exec3.decision).toBe("APPROVAL_REQUIRED");
  });

  it("enforces profile grant boundaries: a grant cannot authorize capabilities absent from profile approvalRequired", () => {
    // tradingview.app is only in pine-tvauto approvalRequired, NOT in cpaa-canary or coka-base
    const tvGrant: CapabilityGrant = {
      grantId: "tv-grant",
      issuedBy: "human",
      approvalChannel: "telegram-totp",
      subjectId: "user-1",
      projectId: "tvauto",
      capabilities: ["tradingview.app"],
      issuedAt: 1000,
      expiresAt: 5000,
      maxUses: 5,
      uses: 0,
    };
    const tvRequest: CapabilityRequest = {
      capability: "tradingview.app",
      subjectId: "user-1",
      projectId: "tvauto",
    };

    // Under pine-tvauto profile: allowed by grant
    const tvEngine = new CapabilityPolicyEngine(pineTvautoProfile, [tvGrant]);
    expect(tvEngine.evaluatePreview(tvRequest, 2000).decision).toBe("ALLOW");

    // Under cpaa-canary profile: tradingview.app has no rule -> must be DENIED, even with grant
    const canaryEngine = new CapabilityPolicyEngine(cpaaCanaryProfile, [tvGrant]);
    const canaryDecision = canaryEngine.evaluatePreview(tvRequest, 2000);
    expect(canaryDecision.decision).toBe("DENY");
    expect(canaryDecision.reason).toContain("No rule permits capability");

    // Under coka-base profile: tradingview.app has no rule -> must be DENIED
    const cokaEngine = new CapabilityPolicyEngine(baseCokaProfile, [tvGrant]);
    expect(cokaEngine.evaluatePreview(tvRequest, 2000).decision).toBe("DENY");
  });

  it("enforces explicit profileId binding on grants", () => {
    const pineGrant: CapabilityGrant = {
      grantId: "pine-bound-grant",
      issuedBy: "human",
      approvalChannel: "telegram-totp",
      subjectId: "user-1",
      projectId: "common-project",
      profileId: "pine-tvauto",
      capabilities: ["host.write"],
      paths: [TVAUTO_ROOT],
      issuedAt: 1000,
      expiresAt: 5000,
      maxUses: 5,
      uses: 0,
    };
    const req: CapabilityRequest = {
      capability: "host.write",
      subjectId: "user-1",
      projectId: "common-project",
      path: `${TVAUTO_ROOT}/file.txt`,
      profileId: "coka-base",
    };

    // Evaluated under coka-base: grant was issued for pine-tvauto, so it must not apply
    const cokaEngine = new CapabilityPolicyEngine(baseCokaProfile, [pineGrant]);
    expect(cokaEngine.evaluatePreview(req, 2000).decision).toBe("APPROVAL_REQUIRED");

    // Evaluated under pine-tvauto: grant matches
    const pineEngine = new CapabilityPolicyEngine(pineTvautoProfile, [pineGrant]);
    const pineReq: CapabilityRequest = { ...req, profileId: "pine-tvauto" };
    expect(pineEngine.evaluatePreview(pineReq, 2000).decision).toBe("ALLOW");
  });

  it("enforces task scope binding (task, workflowId, planSha256, writeTargets)", () => {
    const scopedGrant: CapabilityGrant = {
      grantId: "scoped-grant-1",
      issuedBy: "human",
      approvalChannel: "telegram-totp",
      subjectId: "user-1",
      projectId: "connector",
      profileId: "coka-base",
      capabilities: ["host.write"],
      paths: ["/Users/vicmac/DevMac/connector"],
      task: "project.write",
      workflowId: "wf-otp-task-1",
      planSha256: "2c338c0b2c5dfc690af704af00a4c1d1baef79caa6d575a54c83b71236b5b880",
      writeTargets: ["/Users/vicmac/DevMac/connector/runner/cokacremote/src/approval-tools.ts"],
      issuedAt: 1000,
      expiresAt: 5000,
      maxUses: 10,
      uses: 0,
    };

    const engine = new CapabilityPolicyEngine(baseCokaProfile, [scopedGrant]);

    // Matching exact task scope
    const matchingReq: CapabilityRequest = {
      capability: "host.write",
      subjectId: "user-1",
      projectId: "connector",
      profileId: "coka-base",
      path: "/Users/vicmac/DevMac/connector/runner/cokacremote/src/approval-tools.ts",
      task: "project.write",
      workflowId: "wf-otp-task-1",
      planSha256: "2c338c0b2c5dfc690af704af00a4c1d1baef79caa6d575a54c83b71236b5b880",
    };
    expect(engine.evaluatePreview(matchingReq, 2000).decision).toBe("ALLOW");

    // Mismatched workflowId
    expect(
      engine.evaluatePreview({ ...matchingReq, workflowId: "wf-different" }, 2000).decision,
    ).toBe("APPROVAL_REQUIRED");

    // Mismatched planSha256
    expect(
      engine.evaluatePreview(
        { ...matchingReq, planSha256: "0000000000000000000000000000000000000000000000000000000000000000" },
        2000,
      ).decision,
    ).toBe("APPROVAL_REQUIRED");

    // Mismatched task kind
    expect(
      engine.evaluatePreview({ ...matchingReq, task: "project.exec" }, 2000).decision,
    ).toBe("APPROVAL_REQUIRED");

    // Path outside writeTargets
    expect(
      engine.evaluatePreview(
        { ...matchingReq, path: "/Users/vicmac/DevMac/connector/knowledge/unauthorized.py" },
        2000,
      ).decision,
    ).toBe("APPROVAL_REQUIRED");
  });

  it("reuses a verified workflow grant for the exact root and relative target set", () => {
    const grant: CapabilityGrant = {
      grantId: "canary-grant", issuedBy: "human", approvalChannel: "telegram-totp",
      subjectId: "owner", projectId: "agentcore-canary-mac", profileId: "coka-base",
      capabilities: ["host.read"], paths: [CANARY_ROOT], task: "project.read",
      workflowId: "wf-canary", planId: "canary.md", planSha256: "a".repeat(64),
      writeTargets: ["target.txt"], issuedAt: 1000, expiresAt: 5000, uses: 0, maxUses: 100,
    };
    const policy = new CapabilityPolicyEngine(baseCokaProfile, [grant]);
    const request = {
      capability: "host.read", subjectId: "owner", projectId: grant.projectId,
      profileId: "coka-base", path: CANARY_ROOT, task: "project.read",
      workflowId: grant.workflowId, planId: grant.planId, planSha256: grant.planSha256,
      writeTargets: ["target.txt"], workflowRootScope: true,
    } as const;
    const scope: CapabilityRequest = { ...request, writeTargets: [...request.writeTargets] };
    expect(policy.evaluatePreview(scope, 2000).decision).toBe("ALLOW");
    for (const altered of [
      { workflowRootScope: false }, { path: CANARY_ROOT + "/nested" },
      { writeTargets: ["other.txt"] }, { writeTargets: ["../target.txt"] },
      { writeTargets: [] }, { writeTargets: ["target.txt", "other.txt"] },
      { task: "project.exec" }, { planSha256: "b".repeat(64) }, { planId: undefined },
    ]) {
      expect(policy.evaluatePreview({ ...scope, ...altered }, 2000).decision).toBe("APPROVAL_REQUIRED");
    }
  });

  it("allows scoped ego-browser host.exec under coka-base for WebAIConnector on Mac and Windows", () => {
    const engine = new CapabilityPolicyEngine(baseCokaProfile);

    const winReq: CapabilityRequest = {
      capability: "host.exec",
      subjectId: "oauth:test-user",
      projectId: "webai-connector-win",
      profileId: "coka-base",
      path: "F:\\DevF\\UTIL\\connector\\webaiconnector",
      command: { executable: "ego-browser", args: ["skill"] },
      task: "project.exec",
    };
    expect(engine.evaluatePreview(winReq).decision).toBe("ALLOW");

    const winExeReq: CapabilityRequest = {
      ...winReq,
      command: { executable: "ego-browser.exe", args: ["skill"] },
    };
    expect(engine.evaluatePreview(winExeReq).decision).toBe("ALLOW");

    const macReq: CapabilityRequest = {
      capability: "host.exec",
      subjectId: "oauth:test-user",
      projectId: "webai-connector",
      profileId: "coka-base",
      path: "/Users/vicmac/DevMac/connector/webai/webai-connector",
      command: { executable: "ego-browser", args: ["skill"] },
      task: "project.exec",
    };
    expect(engine.evaluatePreview(macReq).decision).toBe("ALLOW");

    // Arbitrary shell command remains denied or approval required
    const gitReq: CapabilityRequest = {
      ...winReq,
      command: { executable: "git", args: ["status"] },
    };
    expect(engine.evaluatePreview(gitReq).decision).toBe("APPROVAL_REQUIRED");
  });
});
