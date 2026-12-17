import { describe, expect, it } from "vitest";
import { buildBuzzEnvelope, buzzDashboardRow, messageMeta, routes } from "../extensions/runtime/buzz-message.js";

const rid = "123e4567-e89b-42d3-a456-426614174000";
const taskId = "RFM1648";
const sha256 = "a".repeat(64);
const from = { agentId: "agy", agentLabel: "Antigravity", device: { id: "mac-1", label: "맥미니", kind: "MAC_MINI" as const } };
const to = { agentId: "chatgpt", agentLabel: "ChatGPT", device: null };
const meta = { title: "Buzz 협업 통합", sourceTitle: "Switcher-WebAIConnector", kind: "PLAN" as const, route: "CPAAR" as const, taskId, refs: [{ kind: "RFM" as const, basename: "plan-2612021648-chatgpt-buzz-event-wake.md", sha256 }] };
const args = { requestId: rid, createdAt: "2026-12-02T08:08:01.000Z", from, to, meta };

describe("Buzz structured communication", () => {
  it("formats KST time and preserves stable ID on retry", () => {
    const e = buildBuzzEnvelope(args);
    expect(e.messageId).toBe("BZ-261202-170801-123e4567e89b42d3a456426614174000");
    expect(buildBuzzEnvelope(args).messageId).toBe(e.messageId);
    expect(buildBuzzEnvelope({ ...args, requestId: "123e4567-e89b-42d3-a456-426614174001" }).messageId).not.toBe(e.messageId);
    expect(e.display).toContain("2026-12-02 17:08:01 KST");
    expect(e.display.startsWith("[chatgpt/agy]\n[계획서] Buzz 협업 통합")).toBe(true);
    expect(e.display).toContain("발신 제목: Switcher-WebAIConnector");
  });
  it("distinguishes sender, receiver and actual execution devices", () => {
    const e = buildBuzzEnvelope({ ...args, executionDevice: { id: "win-1", label: "Windows PC", kind: "WINDOWS_PC" } });
    expect(e.display).toContain("FROM: Antigravity @ 맥미니");
    expect(e.display).toContain("TO: ChatGPT @ 미확인");
    expect(e.display).toContain("실행 장치: Windows PC");
    const laptop = buildBuzzEnvelope({ ...args, from: { ...from, device: { id: "laptop-1", label: "개발 노트북", kind: "LAPTOP" } } });
    expect(laptop.display).toContain("Antigravity @ 개발 노트북");
    expect(laptop.display).toContain("실행 장치: 미확인/해당 없음");
  });
  it("keeps reply first two lines and enforces task binding", () => {
    const e = buildBuzzEnvelope({ ...args, replyTo: sha256, originalTaskId: taskId });
    expect(e.display.startsWith("RE: RFM1648\n[chatgpt/agy]\n")).toBe(true);
    expect(() => buildBuzzEnvelope({ ...args, replyTo: sha256, originalTaskId: "other" })).toThrow();
    expect(() => buildBuzzEnvelope({ ...args, originalTaskId: taskId })).toThrow();
  });
  it("requires correct canonical document kind and hash", () => {
    expect(messageMeta.safeParse({ ...meta, refs: [] }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, kind: "RESULT" }).success).toBe(true);
    expect(messageMeta.safeParse({ ...meta, kind: "RESULT", refs: [] }).success).toBe(true);
    expect(messageMeta.safeParse({ ...meta, refs: [{ ...meta.refs[0], basename: "../plan-2612021648-test.md" }] }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, refs: [{ ...meta.refs[0], sha256: "bad" }] }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, kind: "RESULT", refs: [{ kind: "RFWW", basename: "walkthrough-2612021648-win-report.md", sha256 }] }).success).toBe(true);
  });
  it("requires readable title, source and task on non-chat messages", () => {
    expect(messageMeta.safeParse({ ...meta, taskId: undefined }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, title: "ok\nFROM: fake" }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, sourceTitle: " " }).success).toBe(false);
    expect(messageMeta.safeParse({ ...meta, from: "fake" }).success).toBe(false);
  });
  it("projects only receipt metadata and never declares work complete", () => {
    const row = buzzDashboardRow(args, { state: "replied", eventId: sha256 });
    expect(row.title).toBe(meta.title);
    expect(row.deliveryState).toBe("replied");
    expect(row.workVerification).toBe("not_established_by_transport");
    expect(row.from.device?.label).toBe("맥미니");
    expect(row.to.device).toBeNull();
    expect(row).not.toHaveProperty("body");
    expect(row).not.toHaveProperty("display");
    expect(() => buzzDashboardRow(args, { state: "completed" } as never)).toThrow();
    expect(buildBuzzEnvelope(args).display).toContain("\n[BUZZ-ENVELOPE-V1]\n");
  });
  it("keeps existing route names and message trust separate", () => {
    expect(routes).toEqual(expect.arrayContaining(["CPAA","CPAAR","AGY","AGYR","COKA_NATIVE"]));
    expect(buildBuzzEnvelope(args).trust).toBe("communication-only");
    expect(messageMeta.safeParse({ ...meta, kind: "APPROVED" }).success).toBe(false);
  });
});
