import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { AgentCoreBroker } from "../extensions/runtime/agentcore-broker.js";
import { ApprovalBroker } from "../extensions/runtime/approval-broker.js";
import { createApprovalResumeHandler, reconcileNativeContinuation } from "../extensions/runtime/approval-resume.js";
import { UniversalExecutionLedger } from "../extensions/runtime/universal-execution-ledger.js";
import { submitNative } from "../extensions/runtime/native-tools.js";
import type { AppConfig } from "../extensions/runtime/config.js";

const tempDirs: string[] = [];
const prevEnv: Record<string, string | undefined> = {};

function makeFixture() {
  const dir = fs.mkdtempSync(path.join(os.homedir(), "coka-resume-"));
  fs.chmodSync(dir, 0o700);
  tempDirs.push(dir);
  const root = path.join(dir, "DevMac");
  fs.mkdirSync(root, { recursive: true });
  fs.writeFileSync(path.join(root, "hello.txt"), "hello", "utf8");

  const optsPath = path.join(dir, "execution-options.json");
  fs.writeFileSync(optsPath, JSON.stringify({
    version: 1,
    combination: { mode: "CRA", selection: "auto", priority: "balanced" },
    features: {
      native: true, read: true, write: true, exec: true, batch: true,
      shortWait: false, fastPolling: true, agy: true, agyReview: true,
      adaptiveTime: true, metrics: true, rdcFallback: true, autoRouting: true,
      cancel: true, nativeConcurrency: true, localBroker: false,
    },
    managedRoots: [root],
    commands: ["python3", "git"],
    timing: { hardMaxSec: 120, nativeTimeoutSec: 30, fastPollSec: 0.25, shortWaitMs: 0 },
    routing: { preferred: "auto", nativeP95Ms: 10, rdcP95Ms: 200, measurementDeviceId: null, measuredAt: null, samples: 0 },
    costs: {},
  }));

  for (const k of ["COKA_EXECUTION_OPTIONS_FILE", "COKA_AUTO_REUSE_MATCHING_GRANT"]) {
    if (!(k in prevEnv)) prevEnv[k] = process.env[k];
  }
  process.env.COKA_EXECUTION_OPTIONS_FILE = optsPath;
  process.env.COKA_AUTO_REUSE_MATCHING_GRANT = "true";

  const broker = new AgentCoreBroker(new Set(["mac-1"]), {
    stateFilePath: path.join(dir, "broker.json"),
  });
  const echoBin = "/bin/echo";
  const echoSha = fs.existsSync(echoBin)
    ? createHash("sha256").update(fs.readFileSync(echoBin)).digest("hex")
    : "a".repeat(64);
  broker.register({
    deviceId: "mac-1", nativeDirect: true, platform: "macos", version: "1.2.0", fingerprint: "mac-fp",
    projects: [{ projectId: "sajuLotto", root, kind: "directory" }],
    backends: ["agentcore.native", "agentcore.antigravity"],
    otpPinMode: "pinned", otpExecutables: ["echo"],
    otpExecutableDigests: { echo: echoSha },
    releaseId: "rel-1", manifestDigest: "c".repeat(64), releaseVerified: true,
  } as any);

  const approvals = new ApprovalBroker();
  const config = { publicUrl: "https://coka.example", agentcoreStateFile: path.join(dir, "broker.json") } as AppConfig;
  const extra = { authInfo: { clientId: "chatgpt-oauth-client", token: "tok", scopes: ["mcp:tools"] } } as any;
  const subjectId = "chatgpt-oauth-client";
  const wireResume = (target: ApprovalBroker, agentcore: AgentCoreBroker = broker) =>
    target.setApprovalResumeHandler(createApprovalResumeHandler({ config, agentcoreBroker: agentcore, approvalBroker: target }));
  return { dir, root, broker, approvals, config, extra, subjectId, wireResume };
}

afterEach(() => {
  for (const [k, v] of Object.entries(prevEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  while (tempDirs.length) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

async function waitFor(condition: () => boolean, timeoutMs = 5000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!condition()) {
    if (Date.now() > deadline) throw new Error("condition not met within timeout");
    await new Promise((r) => setTimeout(r, 25));
  }
}

async function flush(ms = 250): Promise<void> {
  await new Promise((r) => setTimeout(r, ms));
}

function approveEcho(f: ReturnType<typeof makeFixture>, requestId: string, args: string[], maxUses = 10) {
  return f.approvals.approveFromTrustedChannel(requestId, {
    approvedBy: "operator", approvalChannel: "telegram-totp", subjectId: f.subjectId, projectId: "sajuLotto",
    capabilities: ["host.exec"], paths: [f.root], commandSpecs: [{ executable: "echo", args }],
    ttlMs: 60000, maxUses,
  });
}

describe("approval auto-resume", () => {
  it("links the original task automatically and reconciles terminal status without replay or fabricated verification", async () => {
    const f = makeFixture();
    const ledger = new UniversalExecutionLedger(path.join(f.dir,"universal.json"));
    const req = {op:"exec" as const,executable:"echo",args:["ledger-sync"]};
    f.approvals.setApprovalResumeHandler(createApprovalResumeHandler({
      config:f.config,agentcoreBroker:f.broker,approvalBroker:f.approvals,universalLedger:ledger
    }));
    await submitNative(f.config,f.broker,"sajuLotto",req,f.extra,f.approvals);
    const pending = f.approvals.listPending()[0]!;
    ledger.upsertTask({taskId:"sync-task",subjectId:f.subjectId,projectId:"sajuLotto",stage:"PREFLIGHT",
      savedRequest:{kind:"native",nativeRequest:req}});
    ledger.bindApproval(f.subjectId,"sajuLotto","sync-task",{approvalRequestId:pending.requestId,status:"pending",boundAt:Date.now()});
    const grant = approveEcho(f,pending.requestId,req.args);
    await waitFor(()=>ledger.getByTaskId(f.subjectId,"sync-task")?.stage==="EXECUTING");
    const job=f.broker.poll("mac-1")!;
    expect(ledger.getByTaskId(f.subjectId,"sync-task")).toMatchObject({transportRequestId:job.requestId,approvalBinding:{status:"approved"},canReportCompletion:false});
    const done=f.broker.complete("mac-1",job.requestId,"completed",{testsPassed:true,summary:"fixture"});
    f.approvals.retainNativeTerminalReceipt(done);
    const reconcile=()=>reconcileNativeContinuation(f.approvals,f.broker,ledger,f.subjectId,pending.requestId,"sync-task");
    const final=reconcile()!;
    expect(final).toMatchObject({stage:"VERIFYING",executionReceipt:{status:"completed"},canReportCompletion:false});
    expect(reconcile()).toEqual(final);
    expect(reconcileNativeContinuation(f.approvals,f.broker,ledger,"foreign",pending.requestId)).toBeUndefined();
    expect(reconcileNativeContinuation(f.approvals,f.broker,ledger,f.subjectId,pending.requestId,"wrong-task")).toBeUndefined();
    const restored=new UniversalExecutionLedger(path.join(f.dir,"universal.json"));
    expect(reconcileNativeContinuation(f.approvals,f.broker,restored,f.subjectId,pending.requestId)).toEqual(final);
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(f.approvals.getGrant(grant.grantId)?.uses).toBe(1);
  });

  it("does not infer a task association when several tasks share one approval", async () => {
    const f=makeFixture();
    const ledger=new UniversalExecutionLedger(path.join(f.dir,"ambiguous.json"));
    await submitNative(f.config,f.broker,"sajuLotto",{op:"exec",executable:"echo",args:["ambiguous"]},f.extra,f.approvals);
    const pending=f.approvals.listPending()[0]!;
    for(const taskId of ["task-one","task-two"]){
      ledger.upsertTask({taskId,subjectId:f.subjectId,projectId:"sajuLotto",stage:"PREFLIGHT",savedRequest:{kind:"native"}});
      ledger.bindApproval(f.subjectId,"sajuLotto",taskId,{approvalRequestId:pending.requestId,status:"pending",boundAt:Date.now()});
    }
    expect(ledger.findUniqueNativeTaskForApproval(f.subjectId,pending.requestId)).toBeUndefined();
    expect(reconcileNativeContinuation(f.approvals,f.broker,ledger,f.subjectId,pending.requestId)).toBeUndefined();
  });

  it("retains the exact minimal terminal receipt after TTL and approval broker restart without replay", async () => {
    const f = makeFixture();
    const stateFile = path.join(f.dir, "terminal-approvals.json");
    const key = "fixture-integrity-key-0123456789abcdef";
    f.approvals.configurePersistence(stateFile, key);
    f.wireResume(f.approvals);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["receipt-only"] }, f.extra, f.approvals);
    const pending = f.approvals.listPending()[0]!;
    const grant = approveEcho(f, pending.requestId, ["receipt-only"]);
    await waitFor(() => f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.outcome === "dispatched");
    const job = f.broker.poll("mac-1")!;
    const done = f.broker.complete("mac-1", job.requestId, "completed", { testsPassed:true, output:"fixture-raw-output" });
    const future = done.completedAt! + 3600001;
    // Reject foreign owner, wrong project and mismatching transport ID.
    f.approvals.retainNativeTerminalReceipt({...done,subjectId:"foreign"});
    f.approvals.retainNativeTerminalReceipt({...done,projectId:"foreign"});
    f.approvals.retainNativeTerminalReceipt({...done,requestId:"wrong"});
    expect(f.approvals.nativeContinuation(f.subjectId,pending.requestId)?.terminalReceipt).toBeUndefined();
    f.broker.setBeforeTerminalPrune(()=>{throw new Error("fixture persistence failure");});
    expect(f.broker.getForSubject(job.requestId,f.subjectId,future)?.status).toBe("completed");
    f.broker.setBeforeTerminalPrune(j=>f.approvals.retainNativeTerminalReceipt(j));
    expect(f.broker.getForSubject(job.requestId,f.subjectId,future)).toBeUndefined();
    const restored = new ApprovalBroker();
    restored.configurePersistence(stateFile,key);
    const receipt = {requestId:job.requestId,status:"completed",completedAt:done.completedAt,testsPassed:true,uncertainExecution:false};
    expect(restored.nativeContinuation(f.subjectId,pending.requestId)?.terminalReceipt).toEqual(receipt);
    expect(JSON.stringify(restored.nativeContinuation(f.subjectId,pending.requestId))).not.toContain("fixture-raw-output");
    expect(()=>restored.nativeContinuation("foreign",pending.requestId)).toThrow();
    expect(()=>restored.retainNativeTerminalReceipt({...done,status:"failed"})).toThrow("terminal receipt conflict");
    restored.retainNativeTerminalReceipt(done);
    f.wireResume(restored);
    await flush();
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(restored.getGrant(grant.grantId)?.uses).toBe(1);
  });

  it("dispatches the held exec exactly once when the approval is decided", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    const held: any = await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["resume-ok"] }, f.extra, f.approvals);
    expect(held.decision).toBe("APPROVAL_REQUIRED");
    const pending = f.approvals.listPending()[0]!;
    expect(pending.heldNativeAction).toMatchObject({ projectId: "sajuLotto" });

    const grant = approveEcho(f, pending.requestId, ["resume-ok"]);
    await waitFor(() => f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.outcome === "dispatched");

    const continuation = f.approvals.nativeContinuation(f.subjectId, pending.requestId)!;
    const job = f.broker.poll("mac-1");
    expect(job).toBeDefined();
    expect(job!.requestId).toBe(continuation.transportRequestId);
    expect(job!.nativeRequest).toMatchObject({ op: "exec", executable: "echo", args: ["resume-ok"], approvalRequestId: pending.requestId });
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(f.approvals.getGrant(grant.grantId)?.uses).toBe(1);
  });

  it("does not dispatch twice on duplicate decisions, repeated persists, or handler rewiring", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    const held: any = await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["once"] }, f.extra, f.approvals);
    const pending = f.approvals.listPending()[0]!;
    approveEcho(f, pending.requestId, ["once"]);
    await waitFor(() => f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.outcome === "dispatched");

    expect(() => approveEcho(f, pending.requestId, ["once"])).toThrow(/already approved/);
    f.approvals.persist();
    f.approvals.persist();
    f.wireResume(f.approvals);
    await flush();

    expect(f.broker.poll("mac-1")).toBeDefined();
    expect(f.broker.poll("mac-1")).toBeUndefined();
  });

  it("does not dispatch when the approval is denied", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["denied"] }, f.extra, f.approvals);
    const pending = f.approvals.listPending()[0]!;
    f.approvals.denyFromTrustedChannel(pending.requestId);
    await flush();
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.claimedAt).toBeUndefined();
  });

  it("does not dispatch when the request expired before any decision", async () => {
    const f = makeFixture();
    const expiring = new ApprovalBroker(50);
    f.wireResume(expiring);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["stale"] }, f.extra, expiring);
    const pending = expiring.listPending()[0]!;
    await flush(120);
    expect(() => expiring.approveFromTrustedChannel(pending.requestId, {
      approvedBy: "operator", approvalChannel: "telegram-totp", subjectId: f.subjectId, projectId: "sajuLotto",
      capabilities: ["host.exec"], paths: [f.root], commandSpecs: [{ executable: "echo", args: ["stale"] }],
      ttlMs: 60000, maxUses: 10,
    })).toThrow(/expired/);
    await flush();
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(expiring.nativeContinuation(f.subjectId, pending.requestId)?.claimedAt).toBeUndefined();
  });

  it("does not dispatch when the grant is revoked before the claim", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["revoked"] }, f.extra, f.approvals);
    const pending = f.approvals.listPending()[0]!;
    const grant = approveEcho(f, pending.requestId, ["revoked"]);
    // Revoke synchronously, before the async resume handler can claim.
    f.approvals.revokeFromTrustedChannel(grant.grantId);
    await flush();
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.claimedAt).toBeUndefined();
  });

  it("recovers an approved continuation after a restart and dispatches it once", async () => {
    const f = makeFixture();
    const stateFile = path.join(f.dir, "approvals.json");
    const key = "test-integrity-key-0123456789abcdef";
    const before = new ApprovalBroker();
    before.configurePersistence(stateFile, key);
    // The resume handler is wired, but its dispatch broker has no device:
    // the approval is decided while no worker can take it, so the
    // continuation must stay unclaimed.
    const emptyBroker = new AgentCoreBroker(new Set(["mac-1"]), {});
    f.wireResume(before, emptyBroker);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["after-restart"] }, f.extra, before);
    const pending = before.listPending()[0]!;
    before.approveFromTrustedChannel(pending.requestId, {
      approvedBy: "operator", approvalChannel: "telegram-totp", subjectId: f.subjectId, projectId: "sajuLotto",
      capabilities: ["host.exec"], paths: [f.root], commandSpecs: [{ executable: "echo", args: ["after-restart"] }],
      ttlMs: 60000, maxUses: 10,
    });
    await flush();
    expect(before.nativeContinuation(f.subjectId, pending.requestId)?.claimedAt).toBeUndefined();
    expect(f.broker.poll("mac-1")).toBeUndefined();

    const after = new ApprovalBroker();
    after.configurePersistence(stateFile, key);
    f.wireResume(after, f.broker);
    await waitFor(() => after.nativeContinuation(f.subjectId, pending.requestId)?.outcome === "dispatched");
    expect(f.broker.poll("mac-1")).toBeDefined();
    expect(f.broker.poll("mac-1")).toBeUndefined();
  });

  it("resumes on the exact registered worker readiness event without Buzz or a new approval", async () => {
    const f=makeFixture();
    const registered=f.broker.activeDevices()[0]!;
    const disconnected=new AgentCoreBroker(new Set(["mac-1"]),{});
    f.wireResume(f.approvals,disconnected);
    disconnected.setNativeReadinessHandler(()=>f.approvals.reconcileReadyNative());
    await submitNative(f.config,f.broker,"sajuLotto",{op:"exec",executable:"echo",args:["late-worker"]},f.extra,f.approvals);
    const pending=f.approvals.listPending()[0]!;
    const grant=approveEcho(f,pending.requestId,["late-worker"]);
    await flush();
    expect(f.approvals.nativeContinuation(f.subjectId,pending.requestId)?.claimedAt).toBeUndefined();
    disconnected.register({...registered,projects:[{projectId:"other",root:f.root,kind:"directory"}]});
    await flush();
    expect(f.approvals.nativeContinuation(f.subjectId,pending.requestId)?.claimedAt).toBeUndefined();
    disconnected.register(registered);
    await waitFor(()=>f.approvals.nativeContinuation(f.subjectId,pending.requestId)?.outcome==="dispatched");
    disconnected.register(registered);
    disconnected.heartbeat("mac-1");
    await flush();
    expect(disconnected.poll("mac-1")?.nativeRequest).toMatchObject({args:["late-worker"],approvalRequestId:pending.requestId});
    expect(disconnected.poll("mac-1")).toBeUndefined();
    expect(f.approvals.getGrant(grant.grantId)?.uses).toBe(1);
  });

  it("does not auto-resume approvals with no bound native action", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    const pending = f.approvals.requestApproval({
      capability: "host.write", subjectId: f.subjectId, projectId: "sajuLotto",
      path: path.join(f.root, "note.txt"), task: "project.write",
    });
    f.approvals.approveFromTrustedChannel(pending.requestId, {
      approvedBy: "operator", approvalChannel: "telegram-totp", subjectId: f.subjectId, projectId: "sajuLotto",
      capabilities: ["host.write"], paths: [f.root], ttlMs: 60000, maxUses: 10,
    });
    await flush();
    expect(f.broker.poll("mac-1")).toBeUndefined();
    expect(f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.claimedAt).toBeUndefined();
  });

  it("resumes a legacy exec approval from the capability request when no payload was captured", async () => {
    const f = makeFixture();
    f.wireResume(f.approvals);
    await submitNative(f.config, f.broker, "sajuLotto", { op: "exec", executable: "echo", args: ["legacy"] }, f.extra, f.approvals);
    const pending = f.approvals.listPending()[0]!;
    // Simulate an approval created before payload capture existed.
    delete (f.approvals.getPending(pending.requestId) as any).heldNativeAction;
    approveEcho(f, pending.requestId, ["legacy"]);
    await waitFor(() => f.approvals.nativeContinuation(f.subjectId, pending.requestId)?.outcome === "dispatched");
    const job = f.broker.poll("mac-1");
    expect(job?.nativeRequest).toMatchObject({ op: "exec", executable: "echo", args: ["legacy"] });
    expect(f.broker.poll("mac-1")).toBeUndefined();
  });
});
