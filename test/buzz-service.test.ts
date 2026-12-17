import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { buildBuzzEnvelope, messageKinds, type BuzzEndpoint } from "../extensions/runtime/buzz-message.js";
import {
  CliBuzzTransport,
  OwnerBuzzService,
  type BuzzRawEvent,
  type BuzzTransport,
} from "../extensions/runtime/buzz-service.js";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";
import { createRuntimeServices as createServices } from "../extensions/runtime/index.js";

const CHANNEL = "fa366f56-5bb0-4d73-ade7-1c32963bd717";
const SUBJECT = "oauth:test-chatgpt";
const MUSE_PUB = "a".repeat(64);
const AGY_PUB = "b".repeat(64);
const CHATGPT_PUB = "c".repeat(64);
const UNKNOWN_PUB = "d".repeat(64);

const chatgptEndpoint: BuzzEndpoint = {
  agentId: "chatgpt",
  agentLabel: "ChatGPT",
  device: { id: "cloud-openai", label: "OpenAI 클라우드", kind: "CLOUD" },
};
const museEndpoint: BuzzEndpoint = {
  agentId: "muse",
  agentLabel: "김비서",
  device: { id: "muse-vm", label: "김비서 VM", kind: "VM" },
};
const agyEndpoint: BuzzEndpoint = {
  agentId: "agy",
  agentLabel: "Antigravity",
  device: { id: "mac-1", label: "맥미니", kind: "MAC_MINI" },
};

const chatMeta = { title: "연결 확인", sourceTitle: "Buzz 테스트", kind: "CHAT" as const, route: "CHAT" as const, refs: [] };
const rid = (n: number) => `123e4567-e89b-42d3-a456-4266141740${String(n).padStart(2, "0")}`;
const NOW = new Date("2026-12-02T08:00:00.000Z");

class FakeTransport implements BuzzTransport {
  published: { agentName: string; channelId: string; content: string; mentionPubkey?: string }[] = [];
  inbound: BuzzRawEvent[] = [];
  failNext: Error | null = null;
  private counter = 0;

  async publish(args: { agentName: string; channelId: string; content: string; mentionPubkey?: string }) {
    if (this.failNext) {
      const error = this.failNext;
      this.failNext = null;
      throw error;
    }
    this.published.push(args);
    this.counter += 1;
    return { eventId: this.counter.toString(16).padStart(64, "e") };
  }

  async fetch(): Promise<BuzzRawEvent[]> {
    return this.inbound;
  }
}

function makeService(transport: BuzzTransport, registryOverride?: unknown) {
  const dir = mkdtempSync(path.join(tmpdir(), "buzz-service-"));
  const registryFile = path.join(dir, "registry.json");
  const receiptsFile = path.join(dir, "receipts.json");
  const registry = registryOverride ?? {
    version: 1,
    bindings: [{
      subject: SUBJECT,
      agentName: "chatgpt-test",
      endpoint: chatgptEndpoint,
      pubkey: CHATGPT_PUB,
      channelId: CHANNEL,
      channels: [CHANNEL],
      peers: ["muse", "agy"],
    }],
    peers: [
      { endpoint: museEndpoint, pubkey: MUSE_PUB },
      { endpoint: agyEndpoint, pubkey: AGY_PUB },
      { endpoint: chatgptEndpoint, pubkey: CHATGPT_PUB },
    ],
  };
  writeFileSync(registryFile, JSON.stringify(registry));
  const service = new OwnerBuzzService({
    registryFile,
    receiptsFile,
    wrapperPath: "/nonexistent/buzzagent.sh",
    transport,
    now: () => NOW,
    pollIntervalMs: 10,
  });
  return { service, receiptsFile, dir };
}

function inboundEvent(from: BuzzEndpoint, pubkey: string, overrides: {
  to?: BuzzEndpoint;
  kind?: (typeof messageKinds)[number];
  taskId?: string;
  replyTo?: string;
  id?: string;
  created_at?: number;
  body?: string;
} = {}): BuzzRawEvent {
  const envelope = buildBuzzEnvelope({
    requestId: rid(99),
    createdAt: "2026-12-02T07:59:00.000Z",
    from,
    to: overrides.to ?? chatgptEndpoint,
    meta: {
      title: "수신 메시지",
      sourceTitle: "Buzz 테스트",
      kind: overrides.kind ?? "REQUEST",
      route: "COKA_NATIVE",
      ...(overrides.kind === "CHAT" ? {} : { taskId: overrides.taskId ?? "RFM1648" }),
      refs: overrides.kind === "RESULT" ? [{kind:"RFMW",basename:"walkthrough-2612081648-buzz-fixture.md",sha256:"a".repeat(64)}] : [],
    },
    ...(overrides.replyTo ? { replyTo: overrides.replyTo, originalTaskId: overrides.taskId } : {}),
  });
  return {
    id: overrides.id ?? "f".repeat(64),
    pubkey,
    created_at: overrides.created_at ?? 1796189940,
    content: `${envelope.display}\n\n${overrides.body ?? "본문"}`,
  };
}

describe("OwnerBuzzService send", () => {
  it("publishes the envelope through the binding identity and persists a sent receipt", async () => {
    const transport = new FakeTransport();
    const { service, receiptsFile } = makeService(transport);
    const result = await service.send(SUBJECT, { recipient: "muse", body: "안녕하세요", requestId: rid(1), meta: chatMeta });
    expect(result.state).toBe("sent");
    expect(result.messageId).toBe("BZ-261202-170000-123e4567e89b42d3a456426614174001");
    expect(transport.published).toHaveLength(1);
    const published = transport.published[0];
    if (!published) throw new Error("expected one published event");
    expect(published.agentName).toBe("chatgpt-test");
    expect(published.channelId).toBe(CHANNEL);
    expect(published.mentionPubkey).toBe(MUSE_PUB);
    expect(published.content.startsWith("[김비서/chatgpt]\n")).toBe(true);
    expect(published.content).toContain("[BUZZ-ENVELOPE-V1]");
    expect(published.content.endsWith("\n\n안녕하세요")).toBe(true);
    const stored = JSON.parse(readFileSync(receiptsFile, "utf8"));
    expect(stored.receipts).toHaveLength(1);
    const receipt = stored.receipts[0];
    if (!receipt) throw new Error("expected one stored receipt");
    expect(receipt.state).toBe("sent");
    expect(receipt.eventId).toBe(result.eventId);
    expect(receipt.createdAt).toBe("2026-12-02T08:00:00.000Z");
  });

  it("checks a pinned channel and recipient before admission or publication", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const args = { recipient: "muse", body: "fixed notice", requestId: rid(98), meta: chatMeta };
    const expectedRoute = { channelId: CHANNEL, recipientPubkey: MUSE_PUB };
    await expect(service.send(SUBJECT, { ...args, expectedRoute: { ...expectedRoute, recipientPubkey: AGY_PUB } }))
      .rejects.toThrow("Registered Buzz route differs");
    await expect(service.send(SUBJECT, { ...args, expectedRoute: { ...expectedRoute, channelId: "123e4567-e89b-42d3-a456-426614174099" } }))
      .rejects.toThrow("Registered Buzz route differs");
    await expect(service.status(SUBJECT, { requestId: args.requestId })).rejects.toThrow();
    expect(transport.published).toHaveLength(0);
    expect((await service.send(SUBJECT, { ...args, expectedRoute })).state).toBe("sent");
    expect((await service.send(SUBJECT, { ...args, expectedRoute })).deduplicated).toBe(true);
    expect(transport.published).toHaveLength(1);
  });

  it("never republishes a repeated requestId", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    await service.send(SUBJECT, { recipient: "muse", body: "hi", requestId: rid(2), meta: chatMeta });
    const again = await service.send(SUBJECT, { recipient: "muse", body: "hi", requestId: rid(2), meta: chatMeta });
    expect(again.deduplicated).toBe(true);
    expect(again.state).toBe("sent");
    expect(transport.published).toHaveLength(1);
  });

  it("reconciles lost publication receipts without republishing or changing the message", async () => {
    const transport = new FakeTransport();
    const {service}=makeService(transport);
    const args={recipient:"muse",body:"hi",requestId:rid(3),meta:chatMeta};
    const publish=transport.publish.bind(transport);
    const spy=vi.spyOn(transport,"publish").mockImplementationOnce(async input=>{
      const result=await publish(input);
      transport.inbound=[{id:result.eventId,pubkey:CHATGPT_PUB,
        content:input.content,created_at:Math.floor(NOW.getTime()/1000)}];
      throw new Error("relay timeout after publication");
    });
    await expect(service.send(SUBJECT,args)).rejects.toThrow();
    expect((await service.status(SUBJECT,{requestId:rid(3)})).state).toBe("uncertain");
    await expect(service.send(SUBJECT,{...args,body:"changed"})).rejects.toThrow("different original message");
    await expect(service.send(SUBJECT,{...args,recipient:"agy"})).rejects.toThrow("different original message");
    const original=transport.inbound[0]!;
    transport.inbound=[{...original,pubkey:AGY_PUB}];
    expect((await service.send(SUBJECT,args)).state).toBe("uncertain");
    transport.inbound=[original,{...original,id:"a".repeat(64)}];
    expect((await service.send(SUBJECT,args)).reconciliation).toBe("multiple_matching_events");
    transport.inbound=[original];
    expect(await service.send(SUBJECT,args)).toMatchObject({state:"sent",eventId:original.id,deduplicated:true});
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("claims only a known pre-spawn failure once across concurrent retries", async () => {
    const transport=new FakeTransport();
    const {service}=makeService(transport);
    const args={recipient:"muse",body:"hi",requestId:rid(13),meta:chatMeta};
    transport.failNext=Object.assign(new Error("spawn missing"),{code:"ENOENT"});
    await expect(service.send(SUBJECT,args)).rejects.toThrow();
    await Promise.all([service.send(SUBJECT,args),service.send(SUBJECT,args)]);
    expect(transport.published).toHaveLength(1);
    expect((await service.status(SUBJECT,{requestId:rid(13)})).state).toBe("sent");
  });

  it("marks a spawn-level failure as failed, not uncertain", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    transport.failNext = Object.assign(new Error("spawn missing"), { code: "ENOENT" });
    await expect(service.send(SUBJECT, { recipient: "muse", body: "hi", requestId: rid(4), meta: chatMeta })).rejects.toThrow();
    expect((await service.status(SUBJECT, { requestId: rid(4) })).state).toBe("failed");
  });

  it("rejects unregistered subjects and recipients outside the peer ACL", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    await expect(service.send("oauth:nobody", { recipient: "muse", body: "hi", requestId: rid(5), meta: chatMeta })).rejects.toThrow();
    await expect(service.send(SUBJECT, { recipient: "odego", body: "hi", requestId: rid(5), meta: chatMeta })).rejects.toThrow();
    await expect(service.receive("oauth:nobody", { limit: 5 })).rejects.toThrow();
    await expect(service.status("oauth:nobody", { requestId: rid(5) })).rejects.toThrow();
    expect(transport.published).toHaveLength(0);
  });
});

describe("OwnerBuzzService reply", () => {
  it("derives the recipient from the verified original and binds the task", async () => {
    const transport = new FakeTransport();
    transport.inbound = [inboundEvent(museEndpoint, MUSE_PUB, { taskId: "RFM1648", id: "1".repeat(64) })];
    const { service } = makeService(transport);
    const meta = { title: "회신", sourceTitle: "Buzz 테스트", kind: "PROGRESS" as const, route: "COKA_NATIVE" as const, taskId: "RFM1648", refs: [] };
    const result = await service.reply(SUBJECT, { eventId: "1".repeat(64), body: "확인했습니다", requestId: rid(6), meta });
    expect(result.state).toBe("sent");
    const published = transport.published[0];
    if (!published) throw new Error("expected one published event");
    expect(published.mentionPubkey).toBe(MUSE_PUB);
    expect(published.content.startsWith("RE: RFM1648\n[김비서/chatgpt]")).toBe(true);
    expect(published.content).toContain(`REPLY-TO: ${"1".repeat(64)}`);
    const again=await service.reply(SUBJECT,{eventId:"1".repeat(64),body:"확인했습니다",requestId:rid(6),meta});
    expect(again.deduplicated).toBe(true);
    await expect(service.reply(SUBJECT,{eventId:"1".repeat(64),body:"변경",requestId:rid(6),meta})).rejects.toThrow("different original message");
    await expect(service.reply(SUBJECT,{eventId:"2".repeat(64),body:"확인했습니다",requestId:rid(6),meta})).rejects.toThrow("different original message");
    expect(transport.published).toHaveLength(1);
  });

  it("rejects unknown originals, forged senders and task mismatches", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const meta = { title: "회신", sourceTitle: "Buzz 테스트", kind: "PROGRESS" as const, route: "COKA_NATIVE" as const, taskId: "RFM1648", refs: [] };
    await expect(service.reply(SUBJECT, { eventId: "9".repeat(64), body: "x", requestId: rid(7), meta })).rejects.toMatchObject({code:"REPLY_ORIGIN_UNCONFIRMED"});
    await expect(service.status(SUBJECT,{requestId:rid(7)})).rejects.toMatchObject({code:"REQUEST_NOT_FOUND"});
    const duplicate = inboundEvent(museEndpoint, MUSE_PUB, { taskId:"RFM1648", id:"9".repeat(64) });
    transport.inbound = [duplicate, duplicate];
    await expect(service.reply(SUBJECT, { eventId:"9".repeat(64), body:"x", requestId:rid(7), meta })).rejects.toMatchObject({code:"REPLY_ORIGIN_UNCONFIRMED"});
    transport.inbound = [inboundEvent(museEndpoint, UNKNOWN_PUB, { taskId: "RFM1648", id: "2".repeat(64) })];
    await expect(service.reply(SUBJECT, { eventId: "2".repeat(64), body: "x", requestId: rid(7), meta })).rejects.toMatchObject({code:"REPLY_ORIGIN_UNAUTHORIZED"});
    await expect(service.status(SUBJECT,{requestId:rid(7)})).rejects.toMatchObject({code:"REQUEST_NOT_FOUND"});
    transport.inbound = [inboundEvent(museEndpoint, MUSE_PUB, { taskId: "RFM9999", id: "3".repeat(64) })];
    await expect(service.reply(SUBJECT, { eventId: "3".repeat(64), body: "x", requestId: rid(7), meta })).rejects.toThrow();
    expect(transport.published).toHaveLength(0);
  });
});

describe("OwnerBuzzService receive/wait/status", () => {
  it("delivers only verified messages addressed to the caller, with cursor paging", async () => {
    const transport = new FakeTransport();
    const good = inboundEvent(museEndpoint, MUSE_PUB, { id: "1".repeat(64), created_at: 1000, body: "정상" });
    const other = inboundEvent(museEndpoint, MUSE_PUB, { to: agyEndpoint, id: "2".repeat(64), created_at: 1001 });
    const forged = inboundEvent(museEndpoint, AGY_PUB, { id: "3".repeat(64), created_at: 1002 });
    const legacy: BuzzRawEvent = { id: "4".repeat(64), pubkey: MUSE_PUB, created_at: 1003, content: "[chatgpt/muse] 일반 공지" };
    const stranger = inboundEvent(agyEndpoint, UNKNOWN_PUB, { id: "5".repeat(64), created_at: 1004 });
    transport.inbound = [good, other, forged, legacy, stranger];
    const { service } = makeService(transport);
    const first = await service.receive(SUBJECT, { limit: 10 });
    const messages = first.messages as { eventId: string; from: string; content: string }[];
    expect(messages.map(m => m.eventId)).toEqual(["1".repeat(64), "4".repeat(64)]);
    const only = messages[0];
    if (!only) throw new Error("expected exactly one received message");
    expect(only.from).toBe("muse");
    expect(only.content).toContain("정상");
    const second = await service.receive(SUBJECT, { cursor: first.nextCursor as string, limit: 10 });
    expect((second.messages as unknown[]).length).toBe(0);
    await expect(service.receive(SUBJECT, { cursor: "not-a-cursor", limit: 10 })).rejects.toThrow();
  });

  it("describes only the authenticated caller's canonical allowed routes without a relay call", async () => {
    const transport=new FakeTransport();
    const {service,dir}=makeService(transport);
    const fetch=vi.spyOn(transport,"fetch");
    expect(await service.receive(SUBJECT,{limit:5,describeRoute:true})).toEqual({route:{
      agentId:"chatgpt",defaultChannelId:CHANNEL,permittedPeerIds:["agy","muse"],
      evidence:"registered_caller_acl",relayMembership:"not_verified",
      delivery:"not_established_by_route_description"
    }});
    await expect(service.receive(SUBJECT,{limit:5,describeRoute:true,cursor:"opaque"})).rejects.toMatchObject({code:"INVALID_RECEIVE_SCOPE"});
    await expect(service.receive(SUBJECT,{limit:5,describeRoute:true,diagnoseEventId:"a".repeat(64)})).rejects.toMatchObject({code:"INVALID_RECEIVE_SCOPE"});
    await expect(service.receive("oauth:nobody",{limit:5,describeRoute:true})).rejects.toThrow();
    const registryFile=path.join(dir,"registry.json");
    const registry=JSON.parse(readFileSync(registryFile,"utf8"));
    registry.bindings[0].peers=["agy"];
    writeFileSync(registryFile,JSON.stringify(registry));
    const updated=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    expect(await updated.receive(SUBJECT,{limit:5,describeRoute:true})).toMatchObject({route:{permittedPeerIds:["agy"]}});
    expect(fetch).not.toHaveBeenCalled();
    expect(transport.published).toHaveLength(0);
  });

  it("diagnoses only a supplied unique scoped event, using the same inbound filter without consuming receipts", async () => {
    const transport = new FakeTransport();
    const {service,dir} = makeService(transport);
    const scoped = (event: BuzzRawEvent): BuzzRawEvent => ({...event,tags:[["h",CHANNEL],["p",CHATGPT_PUB]]});
    const cases: [BuzzRawEvent,string][] = [
      [scoped(inboundEvent(museEndpoint,MUSE_PUB,{id:"1".repeat(64)})),"verified"],
      [scoped({...inboundEvent(museEndpoint,MUSE_PUB,{id:"2".repeat(64)}),content:"private malformed fixture"}),"verified"],
      [scoped(inboundEvent(museEndpoint,MUSE_PUB,{id:"3".repeat(64),to:agyEndpoint})),"recipient_mismatch"],
      [scoped(inboundEvent(museEndpoint,UNKNOWN_PUB,{id:"4".repeat(64)})),"sender_key_mismatch"],
      [scoped({...inboundEvent(museEndpoint,MUSE_PUB,{id:"5".repeat(64)}),pubkey:undefined}),"sender_key_missing"],
      [scoped(inboundEvent({...museEndpoint,agentId:"unknown"},UNKNOWN_PUB,{id:"6".repeat(64)})),"sender_unregistered"],
      [scoped(inboundEvent(chatgptEndpoint,CHATGPT_PUB,{id:"7".repeat(64)})),"not_in_snapshot_or_scope_unconfirmed"],
      [{...inboundEvent(museEndpoint,MUSE_PUB,{id:"8".repeat(64)}),tags:[["h",CHANNEL],["p",AGY_PUB]]},"not_in_snapshot_or_scope_unconfirmed"],
      [inboundEvent(museEndpoint,MUSE_PUB,{id:"9".repeat(64)}),"not_in_snapshot_or_scope_unconfirmed"],
    ];
    transport.inbound=cases.map(([event])=>event);
    for (const [event,reason] of cases) {
      expect(await service.receive(SUBJECT,{limit:5,diagnoseEventId:event.id})).toEqual({
        diagnostic:{reason,scope:"caller_default_channel_exact_event",coverage:"latest_200_events_only",
          delivery:"not_established_by_diagnostic",workVerification:"not_established_by_transport"}
      });
    }
    const absent="a".repeat(64);
    expect(await service.receive(SUBJECT,{limit:5,diagnoseEventId:absent})).toMatchObject({diagnostic:{reason:"not_in_snapshot_or_scope_unconfirmed"}});
    transport.inbound=[cases[0]![0],cases[0]![0]];
    expect(await service.receive(SUBJECT,{limit:5,diagnoseEventId:cases[0]![0].id})).toMatchObject({diagnostic:{reason:"not_in_snapshot_or_scope_unconfirmed"}});
    await expect(service.receive(SUBJECT,{limit:5,diagnoseEventId:"bad"})).rejects.toMatchObject({code:"INVALID_RECEIVE_SCOPE"});
    await expect(service.receive(SUBJECT,{limit:5,diagnoseEventId:absent,cursor:"opaque"})).rejects.toMatchObject({code:"INVALID_RECEIVE_SCOPE"});
    await expect(service.receive("oauth:nobody",{limit:5,diagnoseEventId:absent})).rejects.toThrow();
    const registryFile=path.join(dir,"registry.json");
    const registry=JSON.parse(readFileSync(registryFile,"utf8"));
    registry.bindings[0].peers=["agy"];
    writeFileSync(registryFile,JSON.stringify(registry));
    const revoked=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    transport.inbound=[cases[0]![0]];
    expect(await revoked.receive(SUBJECT,{limit:5,diagnoseEventId:cases[0]![0].id})).toMatchObject({diagnostic:{reason:"peer_acl_denied"}});
    expect(await revoked.receive(SUBJECT,{limit:5})).toMatchObject({messages:[]});
    expect(transport.published).toHaveLength(0);
  });

  it("does not acknowledge a receipt or advance an inbox cursor during exact diagnosis", async () => {
    const transport=new FakeTransport();
    const {service}=makeService(transport);
    const meta={...chatMeta,taskId:"RFM1648"};
    const requestId=rid(87);
    const sent=await service.send(SUBJECT,{recipient:"muse",body:"request",requestId,meta});
    const reply=inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"1".repeat(64)});
    transport.inbound=[{...reply,tags:[["h",CHANNEL],["p",CHATGPT_PUB]]}];
    expect(await service.receive(SUBJECT,{limit:5,diagnoseEventId:reply.id})).toMatchObject({diagnostic:{reason:"verified"}});
    transport.inbound=[];
    expect(await service.status(SUBJECT,{requestId})).toMatchObject({state:"sent"});
    expect(transport.published).toHaveLength(1);
  });

  it("reconciles replies and acknowledgements onto the caller's receipts", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const taskMeta = { title: "작업 요청", sourceTitle: "Buzz 테스트", kind: "REQUEST" as const, route: "COKA_NATIVE" as const, taskId: "RFM1648", refs: [] };
    const sent = await service.send(SUBJECT, { recipient: "muse", body: "작업 요청", requestId: rid(8), meta: taskMeta });
    const eventId = sent.eventId as string;
    transport.inbound = [inboundEvent(museEndpoint, MUSE_PUB, {
      kind: "ACK", taskId: "RFM1648", replyTo: eventId, id: "6".repeat(64), created_at: 2000,
    })];
    await service.receive(SUBJECT, { limit: 10 });
    expect((await service.status(SUBJECT, { requestId: rid(8) })).state).toBe("acknowledged");
    transport.inbound = [inboundEvent(museEndpoint, MUSE_PUB, {
      kind: "PROGRESS", taskId: "RFM1648", replyTo: eventId, id: "7".repeat(64), created_at: 2001,
    })];
    await service.receive(SUBJECT, { limit: 10 });
    expect((await service.status(SUBJECT, { requestId: rid(8) })).state).toBe("acknowledged");
    transport.inbound=[inboundEvent(museEndpoint,MUSE_PUB,{
      kind:"RESULT",taskId:"RFM1648",replyTo:eventId,id:"9".repeat(64),created_at:2002
    })];
    const received=await service.receive(SUBJECT,{limit:10});
    expect(received.messages).toMatchObject([{kind:"RESULT",taskId:"RFM1648",replyTo:eventId,relatedRequestId:rid(8)}]);
    expect(await service.status(SUBJECT,{requestId:rid(8)})).toMatchObject({
      state:"replied",resultKind:"RESULT",resultEventId:"9".repeat(64),
      requestId:rid(8),eventId,kind:"REQUEST",taskId:"RFM1648",channelId:CHANNEL,
      recipientPubkey:MUSE_PUB,workVerification:"not_established_by_transport"
    });
  });


  it.each(["accepted", "uncertain"])("recovers %s original publication and RESULT together after restart, without resending", async state => {
    const transport = new FakeTransport();
    const { service, dir, receiptsFile } = makeService(transport);
    const meta = { ...chatMeta, kind: "REQUEST" as const, taskId: "RFM1648" };
    const publish = transport.publish.bind(transport);
    const spy = vi.spyOn(transport, "publish").mockImplementationOnce(async input => {
      const result = await publish(input);
      transport.inbound = [{ id: result.eventId, pubkey: CHATGPT_PUB,
        content: input.content, created_at: Math.floor(NOW.getTime() / 1000) }];
      throw new Error("publication response lost");
    });
    await expect(service.send(SUBJECT, { recipient: "muse", body: "original", requestId: rid(71), meta })).rejects.toThrow();
    const original = transport.inbound[0]!;
    const stored = JSON.parse(readFileSync(receiptsFile, "utf8"));
    // Simulate a restart before the publish exception was persisted.
    stored.receipts[0].state = state;
    writeFileSync(receiptsFile, JSON.stringify(stored));
    const result = inboundEvent(museEndpoint, MUSE_PUB, { kind: "RESULT", taskId: "RFM1648",
      replyTo: original.id, id: "1".repeat(64), created_at: Math.floor(NOW.getTime() / 1000) });
    transport.inbound = [original, result, original];
    const restarted = new OwnerBuzzService({ registryFile: path.join(dir, "registry.json"),
      receiptsFile, wrapperPath: "/nonexistent/buzzagent.sh", transport, now: () => NOW });
    const fetch = vi.spyOn(transport, "fetch");
    const received = await restarted.receive(SUBJECT, { limit: 10 });
    expect(received.messages).toMatchObject([{ kind: "RESULT", replyTo: original.id, relatedRequestId: rid(71) }]);
    expect(await restarted.status(SUBJECT, { requestId: rid(71) })).toMatchObject({
      state: "replied", eventId: original.id, resultEventId: result.id, resultKind: "RESULT",
      workVerification: "not_established_by_transport"
    });
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(spy).toHaveBeenCalledTimes(1);
    await restarted.receive(SUBJECT, { cursor: received.nextCursor as string, limit: 10 });
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it.each(["missing", "foreign", "changed", "ambiguous"])("keeps %s original publication unresolved even when a RESULT arrives", async variant => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const meta = { ...chatMeta, kind: "REQUEST" as const, taskId: "RFM1648" };
    const publish = transport.publish.bind(transport);
    const spy = vi.spyOn(transport, "publish").mockImplementationOnce(async input => {
      const result = await publish(input);
      transport.inbound = [{ id: result.eventId, pubkey: CHATGPT_PUB,
        content: input.content, created_at: Math.floor(NOW.getTime() / 1000) }];
      throw new Error("publication response lost");
    });
    await expect(service.send(SUBJECT, { recipient: "muse", body: "original", requestId: rid(72), meta })).rejects.toThrow();
    const original = transport.inbound[0]!;
    const variants = {
      missing: [],
      foreign: [{ ...original, pubkey: AGY_PUB }],
      changed: [{ ...original, content: original.content + "changed" }],
      ambiguous: [original, { ...original, id: "2".repeat(64) }],
    };
    transport.inbound = [...variants[variant as keyof typeof variants], inboundEvent(museEndpoint, MUSE_PUB, {
      kind: "RESULT", taskId: "RFM1648", replyTo: original.id, id: "3".repeat(64),
    })];
    const received = await service.receive(SUBJECT, { limit: 10 });
    expect(received.messages).toHaveLength(1);
    expect((received.messages as Record<string, unknown>[])[0]).not.toHaveProperty("relatedRequestId");
    expect(await service.status(SUBJECT, { requestId: rid(72) })).toMatchObject({ state: "uncertain" });
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it("does not advance a receipt for another peer's ACK or a different task", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const taskMeta = { title: "작업 요청", sourceTitle: "Buzz 테스트", kind: "REQUEST" as const, route: "COKA_NATIVE" as const, taskId: "RFM1648", refs: [] };
    const sent = await service.send(SUBJECT, { recipient: "muse", body: "작업 요청", requestId: rid(12), meta: taskMeta });
    const eventId = sent.eventId as string;
    transport.inbound = [inboundEvent(agyEndpoint, AGY_PUB, {
      kind: "ACK", taskId: "RFM1648", replyTo: eventId, id: "a".repeat(64), created_at: 2100,
    })];
    await service.receive(SUBJECT, { limit: 10 });
    expect((await service.status(SUBJECT, { requestId: rid(12) })).state).toBe("sent");
    transport.inbound = [inboundEvent(museEndpoint, MUSE_PUB, {
      kind: "ACK", taskId: "RFM9999", replyTo: eventId, id: "b".repeat(64), created_at: 2101,
    })];
    await service.receive(SUBJECT, { limit: 10 });
    expect((await service.status(SUBJECT, { requestId: rid(12) })).state).toBe("sent");
  });

  it("wait returns as soon as a verified message arrives and honors the deadline", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const empty = await service.wait(SUBJECT, { limit: 5, waitMs: 60 });
    expect((empty.messages as unknown[]).length).toBe(0);
    transport.inbound = [inboundEvent(agyEndpoint, AGY_PUB, { id: "8".repeat(64), created_at: 3000 })];
    const arrived = await service.wait(SUBJECT, { limit: 5, waitMs: 5000 });
    expect((arrived.messages as unknown[]).length).toBe(1);
  });

  it("waits for the owned original without consuming unrelated inbox messages or republishing", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const meta = { ...chatMeta, taskId: "RFM1648" };
    const requestId = rid(82);
    const sent = await service.send(SUBJECT, { recipient: "muse", body: "request", requestId, meta });
    const ack = inboundEvent(museEndpoint, MUSE_PUB, {kind:"ACK", taskId:"RFM1648", replyTo:sent.eventId as string, id:"1".repeat(64)});
    transport.inbound = [inboundEvent(agyEndpoint, AGY_PUB, {kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"2".repeat(64)}), ack];
    const receive = vi.spyOn(service, "receive");
    const status = vi.spyOn(service, "status");
    expect(await service.wait(SUBJECT,{requestId, until:"acknowledged", limit:5, waitMs:100})).toMatchObject({
      waitMode:"bounded_snapshot", chatWake:"not_supported_by_this_tool", waitOutcome:"matched", receipt:{state:"acknowledged"}
    });
    expect(status).toHaveBeenCalledTimes(1);
    status.mockClear();
    expect(await service.wait(SUBJECT,{requestId,limit:5,waitMs:20})).toMatchObject({until:"replied",waitOutcome:"timeout",receipt:{state:"acknowledged"}});
    expect(status.mock.calls.length).toBeLessThanOrEqual(2);
    const good = inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"3".repeat(64),body:"exact result"});
    transport.inbound.push(good);
    expect(await service.wait(SUBJECT,{requestId,limit:5,waitMs:100})).toMatchObject({
      waitOutcome:"matched", receipt:{state:"replied",resultEventId:good.id}
    });
    expect(receive).not.toHaveBeenCalled();
    expect(transport.published).toHaveLength(1);
    await expect(service.wait("oauth:nobody",{requestId,limit:5,waitMs:1})).rejects.toThrow();
    await expect(service.wait(SUBJECT,{requestId,cursor:"opaque",limit:5,waitMs:1})).rejects.toMatchObject({code:"INVALID_WAIT_SCOPE"});
    await expect(service.wait(SUBJECT,{until:"replied",limit:5,waitMs:1})).rejects.toMatchObject({code:"INVALID_WAIT_SCOPE"});
  });

  it("signals an active exact waiter after a matching committed result, not ACK or unrelated receipt", async () => {
    const transport = new FakeTransport();
    const {service} = makeService(transport);
    const meta = {...chatMeta, taskId:"RFM1648"};
    const requestId = rid(84);
    const sent = await service.send(SUBJECT,{recipient:"muse",body:"request",requestId,meta});
    const other = await service.send(SUBJECT,{recipient:"muse",body:"other",requestId:rid(85),meta});
    vi.useFakeTimers();
    try {
      let resolved = false;
      const wait = service.wait(SUBJECT,{requestId,limit:5,waitMs:5000}).then(result => {resolved=true;return result;});
      await vi.advanceTimersByTimeAsync(0);
      transport.inbound = [
        inboundEvent(museEndpoint,MUSE_PUB,{kind:"ACK",taskId:"RFM1648",replyTo:sent.eventId as string,id:"1".repeat(64)}),
        inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:other.eventId as string,id:"2".repeat(64)}),
      ];
      await service.receive(SUBJECT,{limit:5});
      await vi.advanceTimersByTimeAsync(10);
      expect(resolved).toBe(false);
      const result = inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"3".repeat(64),body:"exact result"});
      transport.inbound.push(result);
      await service.receive(SUBJECT,{limit:5});
      await vi.advanceTimersByTimeAsync(0);
      expect(resolved).toBe(true);
      expect(await wait).toMatchObject({earlyReturn:"local_receipt_change",waitOutcome:"matched",
        receipt:{state:"replied",replyReadback:"verified",reply:{eventId:result.id,content:result.content}}});
      expect(vi.getTimerCount()).toBe(0);
      expect(transport.published).toHaveLength(2);
    } finally {vi.useRealTimers();}
  });

  it("recovers only the original terminal reply for an exact waiter after reconnect", async () => {
    const transport = new FakeTransport();
    const {service,dir} = makeService(transport);
    const meta={...chatMeta,taskId:"RFM1648"};
    const requestId=rid(86);
    const sent=await service.send(SUBJECT,{recipient:"muse",body:"request",requestId,meta});
    const good=inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"1".repeat(64),body:"original result"});
    transport.inbound=[good];
    await service.receive(SUBJECT,{limit:5});
    const registryFile=path.join(dir,"registry.json");
    const restarted=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    const fetch=vi.spyOn(transport,"fetch");
    expect(await restarted.status(SUBJECT,{requestId})).toMatchObject({state:"replied",refreshStatus:"not_needed"});
    expect(fetch).not.toHaveBeenCalled();
    expect(await restarted.status(SUBJECT,{requestId,readReply:true})).toMatchObject({state:"replied",replyReadback:"verified",reply:{eventId:good.id,content:good.content}});
    expect(fetch).toHaveBeenCalledTimes(1);
    fetch.mockClear();
    expect(await restarted.wait(SUBJECT,{requestId,limit:5,waitMs:20})).toMatchObject({waitOutcome:"matched",
      receipt:{replyReadback:"verified",reply:{eventId:good.id,content:good.content}}});
    expect(fetch).toHaveBeenCalledTimes(1);
    transport.inbound=[inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"2".repeat(64)})];
    const missing=await restarted.wait(SUBJECT,{requestId,limit:5,waitMs:20});
    expect(missing).toMatchObject({waitOutcome:"matched",receipt:{resultEventId:good.id,replyReadback:"not_in_snapshot"}});
    expect((missing.receipt as Record<string,unknown>).reply).toBeUndefined();
    fetch.mockRejectedValueOnce(new Error("unavailable"));
    expect(await restarted.wait(SUBJECT,{requestId,limit:5,waitMs:20})).toMatchObject({waitOutcome:"blocked",receipt:{replyReadback:"unavailable"}});
    const registry=JSON.parse(readFileSync(registryFile,"utf8"));
    registry.bindings[0].peers=["agy"];
    writeFileSync(registryFile,JSON.stringify(registry));
    const revoked=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    fetch.mockClear();
    expect(await revoked.wait(SUBJECT,{requestId,limit:5,waitMs:20})).toMatchObject({waitOutcome:"blocked",receipt:{replyReadback:"route_changed"}});
    expect(fetch).not.toHaveBeenCalled();
    expect(transport.published).toHaveLength(1);
  });

  it("stops exact wait on uncertain publication or revoked/unavailable route without retry", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const status = vi.spyOn(service, "status");
    const requestId = rid(83);
    for (const [receipt, waitOutcome] of [
      [{state:"uncertain",refreshStatus:"not_needed"}, "reconcile_required"],
      [{state:"accepted",refreshStatus:"not_needed"}, "reconcile_required"],
      [{state:"sent",refreshStatus:"route_changed"}, "blocked"],
      [{state:"sent",refreshStatus:"unavailable"}, "blocked"],
      [{state:"failed",refreshStatus:"not_needed"}, "failed"],
    ] as const) {
      status.mockReset();
      status.mockResolvedValueOnce(receipt);
      expect(await service.wait(SUBJECT,{requestId,limit:5,waitMs:100})).toMatchObject({waitOutcome,receipt});
      expect(status).toHaveBeenCalledTimes(1);
    }
    expect(transport.published).toHaveLength(0);
  });

  it("refreshes the original receipt and returns the exact result without a receive call or republish", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    const meta = { ...chatMeta, taskId: "RFM1648" };
    const sent = await service.send(SUBJECT, { recipient: "muse", body: "request", requestId: rid(81), meta });
    const good = inboundEvent(museEndpoint, MUSE_PUB, { kind:"RESULT", taskId:"RFM1648", replyTo:sent.eventId as string, id:"1".repeat(64), body:"exact result" });
    transport.inbound = [inboundEvent(agyEndpoint, AGY_PUB, {kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"2".repeat(64)}),
      inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM9999",replyTo:sent.eventId as string,id:"3".repeat(64)}),good];
    expect(await service.status(SUBJECT,{requestId:rid(81)})).toMatchObject({
      state:"replied",refreshStatus:"checked",resultEventId:good.id,
      reply:{eventId:good.id,from:"muse",kind:"RESULT",taskId:"RFM1648",content:good.content},
      workVerification:"not_established_by_transport",
    });
    expect(transport.published).toHaveLength(1);
  });

  it("distinguishes a failed fetch from an empty verified snapshot", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    await service.send(SUBJECT,{recipient:"muse",body:"request",requestId:rid(82),meta:chatMeta});
    const spy = vi.spyOn(transport,"fetch").mockRejectedValueOnce(new Error("transport failure"));
    expect(await service.status(SUBJECT,{requestId:rid(82)})).toMatchObject({state:"sent",refreshStatus:"unavailable"});
    expect(await service.status(SUBJECT,{requestId:rid(82)})).toMatchObject({state:"sent",refreshStatus:"checked"});
    expect(spy).toHaveBeenCalledTimes(2);
    expect(transport.published).toHaveLength(1);
  });

  it("refreshes only the original authorized route after a default channel change", async () => {
    const transport = new FakeTransport();
    const { service, dir } = makeService(transport);
    const registryFile=path.join(dir,"registry.json");
    const registry=JSON.parse(readFileSync(registryFile,"utf8"));
    const nextChannel="123e4567-e89b-42d3-a456-426614174099";
    const meta={...chatMeta,taskId:"RFM1648"};
    const sent=await service.send(SUBJECT,{recipient:"muse",body:"request",requestId:rid(83),meta});
    registry.bindings[0].channelId=nextChannel;
    registry.bindings[0].channels=[nextChannel,CHANNEL];
    writeFileSync(registryFile,JSON.stringify(registry));
    const restarted=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    const good=inboundEvent(museEndpoint,MUSE_PUB,{kind:"RESULT",taskId:"RFM1648",replyTo:sent.eventId as string,id:"4".repeat(64)});
    transport.inbound=[good];
    const spy=vi.spyOn(transport,"fetch");
    expect(await restarted.status(SUBJECT,{requestId:rid(83)})).toMatchObject({state:"sent",refreshStatus:"checked"});
    expect(spy).toHaveBeenLastCalledWith({agentName:"chatgpt-test",channelId:CHANNEL,limit:200});
    good.tags=[["h",CHANNEL],["p",CHATGPT_PUB]];
    expect(await restarted.status(SUBJECT,{requestId:rid(83)})).toMatchObject({state:"replied",reply:{eventId:good.id}});
    registry.bindings[0].channels=[nextChannel];
    writeFileSync(registryFile,JSON.stringify(registry));
    const revoked=new OwnerBuzzService({registryFile,receiptsFile:path.join(dir,"receipts.json"),wrapperPath:"/nonexistent",transport,now:()=>NOW});
    spy.mockClear();
    const result=await revoked.status(SUBJECT,{requestId:rid(83)});
    expect(result.refreshStatus).toBe("route_changed");
    expect(result.reply).toBeUndefined();
    expect(spy).not.toHaveBeenCalled();
  });

  it("status is scoped to the caller's own receipts", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport);
    await expect(service.status(SUBJECT, { requestId: rid(42) })).rejects.toThrow();
    await service.send(SUBJECT, { recipient: "agy", body: "hi", requestId: rid(9), meta: chatMeta });
    const status = await service.status(SUBJECT, { requestId: rid(9) });
    expect(status.state).toBe("sent");
    expect(status.workVerification).toBe("not_established_by_transport");
  });
});

describe("CliBuzzTransport", () => {
  it("invokes the owner wrapper with stdin content and parses the event id", async () => {
    const calls: { file: string; args: string[]; input?: string }[] = [];
    const runner = vi.fn(async (file: string, args: string[], input?: string) => {
      calls.push({ file, args, input });
      return { stdout: JSON.stringify({ event_id: "e".repeat(64) }) };
    });
    const transport = new CliBuzzTransport("/stack/bin/buzzagent.sh", runner as never);
    const sent = await transport.publish({ agentName: "chatgpt-test", channelId: CHANNEL, content: "본문", mentionPubkey: MUSE_PUB });
    expect(sent.eventId).toBe("e".repeat(64));
    const call = calls[0];
    if (!call) throw new Error("expected exactly one wrapper invocation");
    expect(call.file).toBe("/stack/bin/buzzagent.sh");
    expect(call.args).toEqual(["chatgpt-test", "messages", "send", "--channel", CHANNEL, "--content", "-", "--mention", MUSE_PUB]);
    expect(call.input).toBe("본문");
  });

  it.each(["not-json", "{}"])("does not treat an invalid transport response as an empty inbox: %s", async stdout => {
    const runner = vi.fn(async () => ({stdout}));
    const transport = new CliBuzzTransport("/stack/bin/buzzagent.sh",runner as never);
    await expect(transport.fetch({agentName:"chatgpt-test",channelId:CHANNEL,limit:10})).rejects.toThrow("Buzz receive returned");
  });

  it("parses and sorts fetched events, dropping malformed rows", async () => {
    const runner = vi.fn(async () => ({
      stdout: JSON.stringify([
        { id: "b".repeat(64), pubkey: MUSE_PUB, created_at: 20, content: "two" },
        { id: "a".repeat(64), pubkey: MUSE_PUB, created_at: 10, content: "one" },
        { id: "bad", created_at: 30, content: "skip" },
      ]),
    }));
    const transport = new CliBuzzTransport("/stack/bin/buzzagent.sh", runner as never);
    const events = await transport.fetch({ agentName: "chatgpt-test", channelId: CHANNEL, limit: 50 });
    expect(events.map(e => e.content)).toEqual(["one", "two"]);
  });
});

describe("unconfirmed wake retry (2026-12-04 17:25:41 regression)", () => {
  const SUBJECT = "oauth:e7d072fd5aa03a3e2917836c05f3a233ddccc5d018f4551ce1a6765ba8d035bf";
  const event = { eventId: "wake-retry-event", requestId: "wake-retry-request", projectId: "wake-retry-project",
    scopeDigest: "a".repeat(64), type: "approved" as const, occurredAt: 1 };
  const systemEndpoint: BuzzEndpoint = {agentId:"coka-approval",agentLabel:"Coka approval",device:null};
  const systemBinding = {subject:"system:coka-approval",agentName:"coka-approval",endpoint:systemEndpoint,
    pubkey:UNKNOWN_PUB,channelId:CHANNEL,channels:[CHANNEL],peers:["chatgpt"]};
  const receiver = {subject:SUBJECT,agentName:"chatgpt-test",endpoint:chatgptEndpoint,
    pubkey:CHATGPT_PUB,channelId:CHANNEL,channels:[CHANNEL],peers:["coka-approval"]};
  const peers = [{endpoint:systemEndpoint,pubkey:UNKNOWN_PUB},{endpoint:chatgptEndpoint,pubkey:CHATGPT_PUB}];

  it("retries a send whose first attempt was not confirmed and never duplicates a confirmed send", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport, { version: 1, bindings: [systemBinding, receiver], peers });
    transport.failNext = Object.assign(new Error("spawn ENOENT"),{code:"ENOENT"});
    await expect(service.notifyCommittedApproval(SUBJECT, event)).rejects.toThrow("spawn ENOENT");
    expect(transport.published).toHaveLength(0);
    // The broker retry re-invokes the notice once the transport recovers.
    await service.notifyCommittedApproval(SUBJECT, event);
    expect(transport.published).toHaveLength(1);
    expect(transport.published[0]).toMatchObject({ agentName: "coka-approval", mentionPubkey: CHATGPT_PUB, channelId: CHANNEL });
    // A later call is deduplicated: the confirmed send is not repeated.
    await service.notifyCommittedApproval(SUBJECT, event);
    expect(transport.published).toHaveLength(1);
  });
});

describe("approval wake notices", () => {
  const event = {eventId:"private-request:approved",requestId:"private-request",projectId:"private-project",
    scopeDigest:"a".repeat(64),type:"approved" as const,occurredAt:1};
  const systemEndpoint: BuzzEndpoint = {agentId:"coka-approval",agentLabel:"Coka approval",device:null};
  const systemBinding = {subject:"system:coka-approval",agentName:"coka-approval",endpoint:systemEndpoint,
    pubkey:UNKNOWN_PUB,channelId:CHANNEL,channels:[CHANNEL],peers:["chatgpt"]};
  const receiver = {subject:SUBJECT,agentName:"chatgpt-test",endpoint:chatgptEndpoint,
    pubkey:CHATGPT_PUB,channelId:CHANNEL,channels:[CHANNEL],peers:["coka-approval"]};
  const peers = [{endpoint:systemEndpoint,pubkey:UNKNOWN_PUB},{endpoint:chatgptEndpoint,pubkey:CHATGPT_PUB}];
  it("publishes an opaque addressed wake only once and never discloses approval fields", async () => {
    const transport = new FakeTransport();
    const {service,receiptsFile,dir} = makeService(transport,{version:1,bindings:[systemBinding,receiver],peers});
    await service.notifyCommittedApproval(SUBJECT,event);
    await service.notifyCommittedApproval(SUBJECT,event);
    const restarted = new OwnerBuzzService({registryFile:path.join(dir,"registry.json"),receiptsFile,
      wrapperPath:"/unused",transport,now:()=>NOW});
    await restarted.notifyCommittedApproval(SUBJECT,event);
    expect(transport.published).toHaveLength(1);
    expect(transport.published[0]).toMatchObject({agentName:"coka-approval",mentionPubkey:CHATGPT_PUB,channelId:CHANNEL});
    expect(transport.published[0]!.content).toContain("[COKA_APPROVAL_WAKE_V1]");
    const {createHash}=await import("node:crypto");
    const token="approval-"+createHash("sha256").update(JSON.stringify(
      ["coka-approval-wake-v1",event.requestId,CHATGPT_PUB])).digest("hex");
    expect(transport.published[0]!.content).toContain("경로: COKA_NATIVE | TASK: "+token);
    for (const value of [event.eventId,event.requestId,event.projectId,event.scopeDigest,SUBJECT])
      expect(transport.published[0]!.content).not.toContain(value);
  });
  it("skips missing/mismatched bindings, non-approval, and acknowledged events", async () => {
    const transport = new FakeTransport();
    const plain = makeService(transport).service;
    await expect(plain.notifyCommittedApproval(SUBJECT,event)).rejects.toThrow("system_sender_not_registered");
    const service = makeService(transport,{version:1,bindings:[systemBinding,receiver],peers}).service;
    await expect(service.notifyCommittedApproval("other-subject",event)).rejects.toThrow("recipient_not_registered");
    await service.notifyCommittedApproval(SUBJECT,{...event,type:"denied"});
    await service.notifyCommittedApproval(SUBJECT,{...event,acknowledgedAt:2});
    const mismatch = makeService(transport,{version:1,bindings:[systemBinding,{...receiver,peers:[]}],peers}).service;
    await expect(mismatch.notifyCommittedApproval(SUBJECT,event)).rejects.toThrow("recipient_channel_acl_mismatch");
    expect(transport.published).toHaveLength(0);
  });
});

describe("Buzz registry validation", () => {
  it("reports invalid registry across send, receive and status before publication", async () => {
    const transport = new FakeTransport();
    const {service, dir} = makeService(transport);
    writeFileSync(path.join(dir, "registry.json"), "{not valid");
    await expect(service.send(SUBJECT, { recipient: "muse", body: "test", requestId: rid(97), meta: chatMeta })).rejects.toMatchObject({code:"REGISTRY_INVALID"});
    await expect(service.receive(SUBJECT,{limit:1})).rejects.toMatchObject({code:"REGISTRY_INVALID"});
    await expect(service.status(SUBJECT,{requestId:rid(97)})).rejects.toMatchObject({code:"REGISTRY_INVALID"});
    expect(transport.published).toHaveLength(0);
  });

  it("distinguishes malformed receipt storage without publishing", async () => {
    const transport = new FakeTransport();
    const {service, receiptsFile} = makeService(transport);
    writeFileSync(receiptsFile, "{malformed");
    await expect(service.status(SUBJECT,{requestId:rid(97)})).rejects.toMatchObject({code:"RECEIPT_STORE_INVALID"});
    await expect(service.send(SUBJECT,{recipient:"muse",body:"test",requestId:rid(97),meta:chatMeta})).rejects.toMatchObject({code:"RECEIPT_STORE_INVALID"});
    expect(transport.published).toHaveLength(0);
  });

  it("rejects a binding whose channel is outside its ACL", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport, {
      version: 1,
      bindings: [{
        subject: SUBJECT, agentName: "chatgpt-test", endpoint: chatgptEndpoint, pubkey: CHATGPT_PUB,
        channelId: CHANNEL, channels: ["3b4d75dc-4026-474e-9ab3-2bbee321dead"], peers: [],
      }],
      peers: [],
    });
    await expect(service.send(SUBJECT, { recipient: "muse", body: "x", requestId: rid(10), meta: chatMeta })).rejects.toThrow();
  });

  it("rejects a binding that references an unregistered peer", async () => {
    const transport = new FakeTransport();
    const { service } = makeService(transport, {
      version: 1,
      bindings: [{
        subject: SUBJECT, agentName: "chatgpt-test", endpoint: chatgptEndpoint, pubkey: CHATGPT_PUB,
        channelId: CHANNEL, channels: [CHANNEL], peers: ["ghost"],
      }],
      peers: [],
    });
    await expect(service.send(SUBJECT, { recipient: "ghost", body: "x", requestId: rid(11), meta: chatMeta })).rejects.toThrow();
  });
});

describe("createServices Buzz wiring", () => {
  it("stays unregistered without configuration and registers with full configuration", () => {
    const plain = createServices(loadConfig({ MCP_AUTH_TOKEN: "synthetic-unit-test-only" }));
    expect(plain.buzz).toBeUndefined();
    const dir = mkdtempSync(path.join(tmpdir(), "buzz-config-"));
    const configured = createServices(loadConfig({
      MCP_AUTH_TOKEN: "synthetic-unit-test-only",
      MCP_BUZZ_REGISTRY_FILE: path.join(dir, "registry.json"),
      MCP_BUZZ_RECEIPTS_FILE: path.join(dir, "receipts.json"),
      MCP_BUZZ_AGENT_WRAPPER: "/Users/vicmac/DevMac/connector/buzz-stack/bin/buzzagent.sh",
    }));
    expect(configured.buzz).toBeDefined();
  });

  it("rejects a partial Buzz configuration", () => {
    expect(() => loadConfig({
      MCP_AUTH_TOKEN: "synthetic-unit-test-only",
      MCP_BUZZ_REGISTRY_FILE: "/tmp/registry.json",
    })).toThrow();
  });
});
