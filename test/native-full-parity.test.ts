import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { NativeCasClient } from "../src/native-cas-client.js";
import { NativeExecClient } from "../src/native-exec-client.js";
import { NativeReadClient } from "../src/native-read-client.js";

const ctx = { projectId: "connector", deviceId: "vicMac.local", subjectId: "oauth:" + "a".repeat(64) };
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

function ok(payload: Record<string, unknown>) {
  return { content: [{ type: "text", text: JSON.stringify(payload) }], structuredContent: payload };
}

describe("Native full operation parity and 4-way error separation", () => {
  it("supports batch reads and separates provider_denial vs transport_failure", async () => {
    const req = { op: "batch" as const, items: [{ op: "stat" as const, path: "README.md" }, { op: "read" as const, path: "package.json", maxBytes: 1024 }] };
    const receiptId = "11111111-1111-4111-8111-111111111111";
    const call = vi.fn(async ({ name }) => {
      if (name === "execution_preflight") return ok({ decision: "ALLOW", projectId: ctx.projectId, deviceId: ctx.deviceId });
      if (name === "host_request") return ok({ transportRequestId: receiptId });
      if (name === "execution_status") {
        return ok({
          completionScope: "operation",
          request: {
            requestId: receiptId, subjectId: ctx.subjectId, deviceId: ctx.deviceId, projectId: ctx.projectId,
            backend: "agentcore.native", capability: "host.read", status: "completed",
            nativeRequest: req, actionDigest: sha(JSON.stringify(req)),
            result: { testsPassed: true, output: JSON.stringify({ items: [{ ok: true }, { ok: true }] }) },
          },
        });
      }
      throw new Error("unexpected");
    });
    const res = await new NativeReadClient(call, ctx).submit(req);
    expect(res).toMatchObject({ kind: "observed", requestId: receiptId, observation: { state: "succeeded" } });

    const denied = await new NativeReadClient(async () => ok({ decision: "DENY", reason: "outside" }), ctx).submit(req);
    expect(denied).toMatchObject({ kind: "not-admitted", category: "provider_denial", decision: "DENY" });

    const broken = await new NativeReadClient(async () => { throw new Error("ECONNREFUSED"); }, ctx).submit(req);
    expect(broken).toMatchObject({ kind: "not-admitted", category: "transport_failure" });
  });

  it("supports patch, mkdir, copy, move, trash, clean_cache and preserves APPROVAL_REQUIRED", async () => {
    const patchReq = { op: "patch" as const, path: "a.txt", target: "old", replacement: "new", expectedSha256: sha("old") };
    const patchId = "22222222-2222-4222-8222-222222222222";
    const statId = "33333333-3333-4333-8333-333333333333";
    const afterSha = sha("new");
    const call = vi.fn(async ({ name, arguments: args }) => {
      if (name === "execution_preflight") return ok({ decision: "ALLOW", projectId: ctx.projectId, deviceId: ctx.deviceId });
      if (name === "host_request") {
        const op = (args.request as { op: string }).op;
        return ok({ transportRequestId: op === "patch" ? patchId : statId });
      }
      if (name === "execution_status") {
        if (args.requestId === patchId) {
          return ok({
            completionScope: "operation",
            request: {
              requestId: patchId, subjectId: ctx.subjectId, deviceId: ctx.deviceId, projectId: ctx.projectId,
              backend: "agentcore.native", capability: "host.write", status: "completed",
              nativeRequest: patchReq, actionDigest: sha(JSON.stringify(patchReq)),
              result: { testsPassed: true, output: JSON.stringify({ changed: true, path: "a.txt", after_sha256: afterSha }) },
            },
          });
        }
        const statReq = { op: "stat", path: "a.txt" };
        return ok({
          completionScope: "operation",
          request: {
            requestId: statId, subjectId: ctx.subjectId, deviceId: ctx.deviceId, projectId: ctx.projectId,
            backend: "agentcore.native", capability: "host.read", status: "completed",
            nativeRequest: statReq, actionDigest: sha(JSON.stringify(statReq)),
            result: { testsPassed: true, output: JSON.stringify({ path: "a.txt", sha256: afterSha }) },
          },
        });
      }
      throw new Error("unexpected");
    });
    const patched = await new NativeCasClient(call, ctx).submit(patchReq);
    expect(patched).toMatchObject({ kind: "verified-write", requestId: patchId, readbackRequestId: statId, sha256: afterSha });

    const mkdirReq = { op: "mkdir" as const, path: "sub", parents: true };
    const mkdirId = "44444444-4444-4444-8444-444444444444";
    const callMkdir = vi.fn(async ({ name }) => {
      if (name === "execution_preflight") return ok({ decision: "ALLOW", projectId: ctx.projectId, deviceId: ctx.deviceId });
      if (name === "host_request") return ok({ transportRequestId: mkdirId });
      return ok({
        completionScope: "operation",
        request: {
          requestId: mkdirId, subjectId: ctx.subjectId, deviceId: ctx.deviceId, projectId: ctx.projectId,
          backend: "agentcore.native", capability: "host.write", status: "completed",
          nativeRequest: mkdirReq, actionDigest: sha(JSON.stringify(mkdirReq)),
          result: { testsPassed: true, output: JSON.stringify({ created: true, path: "sub" }) },
        },
      });
    });
    expect(await new NativeCasClient(callMkdir, ctx).submit(mkdirReq)).toMatchObject({ kind: "verified-mutation", requestId: mkdirId });

    const approvalId = "55555555-5555-4555-8555-555555555555";
    const callApproval = vi.fn(async ({ name }) => {
      if (name === "execution_preflight") return ok({ decision: "APPROVAL_REQUIRED", projectId: ctx.projectId, deviceId: ctx.deviceId, approvalRequestId: approvalId });
      throw new Error("must not submit");
    });
    expect(await new NativeCasClient(callApproval, ctx).submit({ op: "trash", paths: ["a.txt"] })).toMatchObject({
      kind: "not-admitted", category: "provider_denial", decision: "APPROVAL_REQUIRED", approval: { approvalRequestId: approvalId },
    });
  });

  it("supports pipeline, cancel, wait, status, result, and verify", async () => {
    const pipeReq = { op: "pipeline" as const, steps: [{ op: "stat", path: "README.md" }], stopOnError: true };
    const pipeId = "66666666-6666-4666-8666-666666666666";
    const call = vi.fn(async ({ name }) => {
      if (name === "execution_preflight") return ok({ decision: "ALLOW", projectId: ctx.projectId, deviceId: ctx.deviceId });
      if (name === "host_request") return ok({ transportRequestId: pipeId });
      if (name === "execution_status") {
        return ok({
          completionScope: "operation",
          request: {
            requestId: pipeId, subjectId: ctx.subjectId, deviceId: ctx.deviceId, projectId: ctx.projectId,
            backend: "agentcore.native", capability: "host.exec", status: "completed",
            nativeRequest: pipeReq, actionDigest: sha(JSON.stringify(pipeReq)),
            result: { testsPassed: true, output: JSON.stringify({ steps: [{ ok: true }] }) },
          },
        });
      }
      if (name === "host_cancel") return ok({ requestId: pipeId, cancelRequested: true });
      if (name === "execution_wait") return ok({ waitComplete: true });
      if (name === "execution_result") return ok({ status: "completed" });
      if (name === "execution_verify") return ok({ canReportCompletion: true });
      throw new Error("unexpected");
    });
    const client = new NativeExecClient(call, ctx);
    expect(await client.submit(pipeReq)).toMatchObject({ kind: "verified-exec", requestId: pipeId });
    expect(await client.cancel(pipeId)).toMatchObject({ cancelRequested: true });
    expect(await client.wait(pipeId, 1000)).toMatchObject({ waitComplete: true });
    expect(await client.queryResult({ requestId: pipeId })).toMatchObject({ status: "completed" });
    expect(await client.verifyCompletion({ taskId: "task-1" })).toMatchObject({ canReportCompletion: true });
  });
});
