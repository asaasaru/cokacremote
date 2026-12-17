import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { describe, expect, it, vi } from "vitest";
import * as z from "zod/v4";
import { registerBuzzTools, type BuzzService } from "../extensions/runtime/buzz-tools.js";
import { BuzzToolError } from "../extensions/runtime/buzz-service.js";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../src/mcp-server.js";
import { createRuntimeServices as createServices, registerRuntimeTools } from "../extensions/runtime/index.js";

async function buzzCatalog(enabled: boolean) {
  const config = loadConfig({ MCP_AUTH_TOKEN: "synthetic-unit-test-only" }, "/tmp");
  const services = createServices(config);
  if (enabled) services.buzz = fixture().service;
  const server = createMcpServer(config, services, { registerAdditionalTools: server => registerRuntimeTools(server, config, services) });
  const client = new Client({ name: "buzz-catalog-test", version: "1.0.0" });
  const [ct, st] = InMemoryTransport.createLinkedPair();
  await server.connect(st);
  await client.connect(ct);
  try { return (await client.listTools()).tools.map(tool => tool.name).filter(name => name.startsWith("buzz_")).sort(); }
  finally { await client.close(); await server.close(); }
}

describe("Buzz registration boundary", () => {
  it("does not expose Buzz tools without a service", async () => {
    expect(await buzzCatalog(false)).toEqual([]);
  });
  it("exposes the five tools through MCP with an injected test service", async () => {
    expect(await buzzCatalog(true)).toEqual(["buzz_receive", "buzz_reply", "buzz_send", "buzz_status", "buzz_wait"]);
  });
});

function fixture() {
  const service: BuzzService = {
    send: vi.fn(async () => ({ state: "accepted" })),
    receive: vi.fn(async () => ({ messages: [] })),
    wait: vi.fn(async () => ({ messages: [] })),
    reply: vi.fn(async () => ({ state: "accepted" })),
    status: vi.fn(async () => ({ state: "uncertain" })),
  };
  const tools = new Map<string, { config: { inputSchema: z.ZodRawShape };
    handler: (args: any, extra: any) => Promise<any> }>();
  const server = { registerTool: (name: string, config: any, handler: any) => {
    tools.set(name, { config, handler });
  }} as unknown as McpServer;
  registerBuzzTools(server, loadConfig({ MCP_AUTH_TOKEN: "synthetic-unit-test-only" }, "/tmp"), service);
  const invoke = (name: string, args: unknown, extra: unknown = { authInfo: { clientId: "caller" } }) => {
    const tool = tools.get(name)!;
    return tool.handler(z.object(tool.config.inputSchema).parse(args), extra);
  };
  return { service, tools, invoke };
}
const rid = "123e4567-e89b-42d3-a456-426614174000";
const meta = { title: "연결 확인", sourceTitle: "Buzz 테스트", kind: "CHAT", route: "CHAT", refs: [] };
describe("Buzz candidate MCP tools", () => {
  it("registers only five narrow communication operations", () => {
    expect([...fixture().tools.keys()]).toEqual(["buzz_send", "buzz_receive", "buzz_wait", "buzz_reply", "buzz_status"]);
  });
  it("takes sender from authenticated connection, never tool arguments", async () => {
    const { service, invoke } = fixture();
    const result = await invoke("buzz_send", { recipient: "muse", body: "hello", requestId: rid, meta, sender: "someone-else", relay: "https://example.invalid" },
      { authInfo: { clientId: "client", extra: { connectionSubject: "bound" } } });
    expect(result.structuredContent).toEqual({ state: "accepted" });
    expect(service.send).toHaveBeenCalledWith("bound", { recipient: "muse", body: "hello", requestId: rid, meta });
  });
  it("passes only a complete validated optional route precondition", async () => {
    const { service, invoke } = fixture();
    const args = { recipient: "muse", body: "hello", requestId: rid, meta };
    const expectedRoute = { channelId: rid, recipientPubkey: "a".repeat(64) };
    await invoke("buzz_send", { ...args, expectedRoute });
    expect(service.send).toHaveBeenCalledWith("caller", { ...args, expectedRoute });
    expect(() => invoke("buzz_send", { ...args, expectedRoute: { channelId: rid } })).toThrow();
    expect(() => invoke("buzz_send", { ...args, expectedRoute: { ...expectedRoute, recipientPubkey: "bad" } })).toThrow();
    expect(service.send).toHaveBeenCalledTimes(1);
  });
  it("requires authentication for all tools", async () => {
    const { service, invoke } = fixture();
    const inputs = { buzz_send: { recipient: "muse", body: "hello", requestId: rid, meta },
      buzz_receive: {}, buzz_wait: {}, buzz_reply: { eventId: "a".repeat(64), body: "reply", requestId: rid, meta },
      buzz_status: { requestId: rid, meta } };
    for (const [name, args] of Object.entries(inputs)) expect((await invoke(name, args, {})).isError).toBe(true);
    for (const method of Object.values(service)) expect(method).not.toHaveBeenCalled();
  });
  it("limits message, ID and wait input", () => {
    const { invoke } = fixture();
    expect(() => invoke("buzz_wait", { waitMs: 20001 })).toThrow();
    expect(() => invoke("buzz_receive", { limit: 21 })).toThrow();
    expect(() => invoke("buzz_send", { recipient: "../other", body: "hi", requestId: rid, meta })).toThrow();
    expect(() => invoke("buzz_send", { recipient: "muse", body: "가".repeat(2000), requestId: rid, meta })).toThrow();
    expect(() => invoke("buzz_reply", { eventId: "bad", body: "hi", requestId: rid, meta })).toThrow();
    expect(() => invoke("buzz_status", { requestId: "bad" })).toThrow();
  });
  it("derives reply peer in backend and scopes reads to caller", async () => {
    const { service, invoke } = fixture();
    await invoke("buzz_reply", { eventId: "b".repeat(64), body: "reply", requestId: rid, meta, recipient: "other" });
    expect(service.reply).toHaveBeenCalledWith("caller", { eventId: "b".repeat(64), body: "reply", requestId: rid, meta });
    await invoke("buzz_receive", { cursor: "opaque", limit: 4 });
    expect(service.receive).toHaveBeenCalledWith("caller", { cursor: "opaque", limit: 4 });
    await invoke("buzz_receive", { diagnoseEventId: "a".repeat(64) });
    expect(service.receive).toHaveBeenCalledWith("caller", { diagnoseEventId: "a".repeat(64), limit: 10 });
    expect(() => invoke("buzz_receive", { diagnoseEventId: "bad" })).toThrow();
    await invoke("buzz_receive", { describeRoute: true });
    expect(service.receive).toHaveBeenCalledWith("caller", { describeRoute: true, limit: 10 });
    expect(() => invoke("buzz_receive", { describeRoute: "true" })).toThrow();
    await invoke("buzz_wait", { waitMs: 100 });
    expect(service.wait).toHaveBeenCalledWith("caller", { waitMs: 100, limit: 10 });
    await invoke("buzz_wait", { requestId: rid, until: "acknowledged", waitMs: 100 });
    expect(service.wait).toHaveBeenCalledWith("caller", { requestId: rid, until: "acknowledged", waitMs: 100, limit: 10 });
    expect(() => invoke("buzz_wait", { requestId: "bad" })).toThrow();
    expect(() => invoke("buzz_wait", { requestId: rid, until: "completed" })).toThrow();
    await invoke("buzz_status", { requestId: rid });
    expect(service.status).toHaveBeenCalledWith("caller", { requestId: rid });
  });
  it("exposes exact owned request reply readback without a send or inbox scan", async () => {
    const { service, invoke } = fixture();
    const extra = { authInfo: { clientId: "caller", extra: { connectionSubject: "bound" } } };
    await invoke("buzz_status", { requestId: rid, readReply: true, subject: "other" }, extra);
    expect(service.status).toHaveBeenCalledWith("bound", { requestId: rid, readReply: true });
    expect(() => invoke("buzz_status", { requestId: rid, readReply: "true" })).toThrow();
    expect((await invoke("buzz_status", { requestId: rid, readReply: true }, {})).isError).toBe(true);
    expect(service.status).toHaveBeenCalledTimes(1);
    expect(service.receive).not.toHaveBeenCalled();
    expect(service.send).not.toHaveBeenCalled();
    expect(service.reply).not.toHaveBeenCalled();
  });
  it("does not expose raw transport errors or retry a send", async () => {
    const { service, invoke } = fixture();
    vi.mocked(service.send).mockRejectedValueOnce(new Error("private diagnostic"));
    const result = await invoke("buzz_send", { recipient: "muse", body: "hello", requestId: rid, meta });
    expect(result.isError).toBe(true);
    expect(JSON.stringify(result)).not.toContain("private diagnostic");
    expect(service.send).toHaveBeenCalledTimes(1);
  });
  it("logs fixed diagnostic codes without raw exception data", async () => {
    const {service, invoke} = fixture();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    try {
      vi.mocked(service.status).mockRejectedValueOnce(new BuzzToolError("REGISTRY_INVALID", "Buzz registry JSON or schema is invalid."));
      const result = await invoke("buzz_status", {requestId:rid});
      expect(result.isError).toBe(true);
      expect(JSON.stringify(result)).toContain("REGISTRY_INVALID");
      expect(warn).toHaveBeenCalledWith(JSON.stringify({event:"buzz_tool_failure",code:"REGISTRY_INVALID"}));
      vi.mocked(service.receive).mockRejectedValueOnce(new Error("private diagnostic"));
      await invoke("buzz_receive",{});
      expect(warn).toHaveBeenCalledWith(JSON.stringify({event:"buzz_tool_failure",code:"UNCLASSIFIED"}));
      expect(JSON.stringify(warn.mock.calls)).not.toContain("private diagnostic");
    } finally { warn.mockRestore(); }
  });

  it("exposes structured BuzzToolError codes safely", async () => {
    const { service, invoke } = fixture();
    vi.mocked(service.send).mockRejectedValueOnce(new BuzzToolError("RECIPIENT_UNAVAILABLE", "Recipient is outside the caller's peer ACL"));
    const sendRes = await invoke("buzz_send", { recipient: "agy", body: "hello", requestId: rid, meta });
    expect(sendRes.isError).toBe(true);
    expect(JSON.stringify(sendRes)).toContain("RECIPIENT_UNAVAILABLE");

    vi.mocked(service.status).mockRejectedValueOnce(new BuzzToolError("REQUEST_NOT_FOUND", "Unknown Buzz request ID for this caller"));
    const statusRes = await invoke("buzz_status", { requestId: rid });
    expect(statusRes.isError).toBe(true);
    expect(JSON.stringify(statusRes)).toContain("REQUEST_NOT_FOUND");
  });
});
