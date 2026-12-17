/** Owner-transport Buzz service (RFM1648).
 *
 * Implements the BuzzService boundary from buzz-tools.ts against the existing
 * owner-managed Buzz transport: the buzz-stack wrapper `buzzagent.sh <name>`,
 * which runs the Buzz CLI with the named agent's server-side credential file.
 * This module never reads key material; the registry stores only the agent
 * name (which implies the credential file path inside the wrapper), the
 * registered pubkey, and ACL data.
 *
 * Enforcement, per the RFM1648 plan:
 * - The authenticated Coka subject is mapped to a registered Buzz identity by
 *   the server-side registry file. Unregistered subjects are rejected.
 * - Sends/replies are limited to registered peers on the binding's channel.
 * - A durable receipt (first-admission createdAt + envelope) is persisted
 *   BEFORE publishing. A repeated requestId reconciles against the stored
 *   exact receipt; only a proven pre-spawn failure is retryable. An uncertain
 *   publication is resolved by a unique matching event, never replayed.
 * - Inbound messages are delivered only when the sender pubkey matches the
 *   registered peer that the envelope claims, on the caller's own channel.
 * - Messages are communication only, never execution authorization.
 */
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
// Ported from legacy engine: approval broker not yet ported, so the delivery
// event shape is declared locally (structural, matches approval-broker.ts).
export interface ApprovalDeliveryEvent {
  eventId: string;
  requestId: string;
  projectId: string;
  scopeDigest: string;
  workflowId?: string;
  planId?: string;
  planSha256?: string;
  type: "approved" | "denied" | "request_expired" | "grant_expired" | "grant_revoked" | "grant_exhausted";
  occurredAt: number;
  acknowledgedAt?: number;
}
import { existsSync, mkdirSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";
import * as z from "zod/v4";
import { buildBuzzEnvelope, buzzAgentIdForDisplayName, endpoint, type BuzzEndpoint, type BuzzMessageMeta } from "./buzz-message.js";
import type { BuzzService } from "./buzz-tools.js";

const hash = z.string().regex(/^[a-f0-9]{64}$/);
const uuid = z.string().uuid();
const agentName = z.string().regex(/^[a-z0-9][a-z0-9-]{0,39}$/);

const bindingSchema = z.object({
  subject: z.string().trim().min(1).max(256),
  agentName,
  endpoint,
  pubkey: hash,
  channelId: uuid,
  channels: z.array(uuid).min(1).max(32),
  peers: z.array(z.string().regex(/^[a-zA-Z0-9가-힣_-]{1,40}$/)).max(64),
}).strict();

const peerSchema = z.object({ endpoint, pubkey: hash }).strict();

const registrySchema = z.object({
  version: z.literal(1),
  bindings: z.array(bindingSchema).min(1),
  peers: z.array(peerSchema),
}).strict();

export type BuzzBinding = z.infer<typeof bindingSchema>;
export type BuzzRegistry = z.infer<typeof registrySchema>;

export interface BuzzRawEvent {
  id: string;
  pubkey?: string;
  created_at: number;
  content: string;
  tags?: unknown;
}

/** The existing owner transport. Implementations must publish/fetch through
 * the registered identity only; no relay URL or key is accepted from callers. */
export interface BuzzTransport {
  publish(args: { agentName: string; channelId: string; content: string; mentionPubkey?: string }): Promise<{ eventId: string }>;
  fetch(args: { agentName: string; channelId: string; limit: number; before?: number }): Promise<BuzzRawEvent[]>;
}

export type BuzzCommandRunner = (
  file: string,
  args: string[],
  input: string | undefined,
  timeoutMs: number,
) => Promise<{ stdout: string }>;

const defaultRunner: BuzzCommandRunner = (file, args, input, timeoutMs) =>
  new Promise((resolve, reject) => {
    const child = execFile(
      file,
      args,
      { timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 },
      (error, stdout) => {
        if (error) reject(error);
        else resolve({ stdout: String(stdout) });
      },
    );
    child.stdin?.end(input ?? "");
  });

/** Publishes/fetches through the buzz-stack owner wrapper (buzzagent.sh).
 * The wrapper resolves the agent's credential file server-side; this class
 * only ever passes the registered agent name and channel/message arguments. */
export class CliBuzzTransport implements BuzzTransport {
  constructor(
    private readonly wrapperPath: string,
    private readonly runner: BuzzCommandRunner = defaultRunner,
  ) {}

  async publish(args: { agentName: string; channelId: string; content: string; mentionPubkey?: string }): Promise<{ eventId: string }> {
    const cliArgs = [args.agentName, "messages", "send", "--channel", args.channelId, "--content", "-"];
    if (args.mentionPubkey) cliArgs.push("--mention", args.mentionPubkey);
    const { stdout } = await this.runner(this.wrapperPath, cliArgs, args.content, 90_000);
    try {
      const parsed = JSON.parse(stdout) as { event_id?: unknown };
      if (typeof parsed.event_id === "string" && /^[a-f0-9]{64}$/.test(parsed.event_id)) {
        return { eventId: parsed.event_id };
      }
    } catch {
      // Fall through to the bare-hex scan used by existing owner tooling.
    }
    const match = stdout.match(/[0-9a-f]{64}/);
    if (!match) throw new Error("Buzz publish returned no event id");
    return { eventId: match[0] };
  }

  async fetch(args: { agentName: string; channelId: string; limit: number; before?: number }): Promise<BuzzRawEvent[]> {
    const cliArgs = [args.agentName, "messages", "get", "--channel", args.channelId, "--limit", String(Math.min(200, Math.max(1, args.limit)))];
    if (args.before !== undefined) cliArgs.push("--before", String(args.before));
    const { stdout } = await this.runner(this.wrapperPath, cliArgs, undefined, 60_000);
    let parsed: unknown;
    try {
      parsed = JSON.parse(stdout);
    } catch {
      throw new Error("Buzz receive returned invalid JSON");
    }
    if (!Array.isArray(parsed)) throw new Error("Buzz receive returned an invalid event list");
    const events: BuzzRawEvent[] = [];
    for (const raw of parsed) {
      if (!raw || typeof raw !== "object") continue;
      const e = raw as Record<string, unknown>;
      if (typeof e.id !== "string" || !/^[a-f0-9]{64}$/.test(e.id)) continue;
      if (typeof e.content !== "string" || typeof e.created_at !== "number") continue;
      events.push({
        id: e.id,
        pubkey: typeof e.pubkey === "string" ? e.pubkey : undefined,
        created_at: e.created_at,
        content: e.content,
        tags: e.tags,
      });
    }
    return events.sort((a, b) => a.created_at - b.created_at || a.id.localeCompare(b.id));
  }
}

const receiptState = z.enum(["accepted", "sent", "acknowledged", "replied", "uncertain", "failed"]);
export type BuzzReceiptState = z.infer<typeof receiptState>;

export interface BuzzReceiptRecord {
  requestId: string;
  subject: string;
  messageId: string;
  createdAt: string;
  updatedAt: string;
  state: BuzzReceiptState;
  firstConfirmationObservedAt?: string;
  firstConfirmationEventAt?: string;
  firstConfirmationEventId?: string;
  channelId: string;
  eventId?: string;
  replyTo?: string;
  payloadSha256?: string;
  senderPubkey?: string;
  recipientPubkey?: string;
  retryableBeforePublish?: boolean;
  resultEventId?: string;
  resultKind?: string;
  envelope: {
    requestId: string;
    createdAt: string;
    from: BuzzEndpoint;
    to: BuzzEndpoint;
    meta: BuzzMessageMeta;
    replyTo?: string;
    originalTaskId?: string;
  };
}

interface ReceiptFile {
  version: 1;
  receipts: BuzzReceiptRecord[];
}

/** Durable receipt store. Writes are serialized and atomic (tmp + rename) so
 * a crash between admission and publish leaves an "accepted"/"uncertain"
 * receipt that reconciles instead of duplicating the send. */
class ReceiptStore {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly filePath: string) {}

  private load(): ReceiptFile {
    let raw: string;
    try {
      raw = readFileSync(this.filePath, "utf8");
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return { version: 1, receipts: [] };
      throw new BuzzToolError("RECEIPT_STORE_UNAVAILABLE", "Buzz receipt storage cannot be read; reconcile the existing request ID before retrying.");
    }
    let parsed: ReceiptFile;
    try {
      parsed = JSON.parse(raw) as ReceiptFile;
    } catch {
      throw new BuzzToolError("RECEIPT_STORE_INVALID", "Buzz receipt store is malformed; reconcile the existing request ID before retrying.");
    }
    if (!parsed || parsed.version !== 1 || !Array.isArray(parsed.receipts)) {
      throw new BuzzToolError("RECEIPT_STORE_INVALID", "Buzz receipt store is malformed; reconcile the existing request ID before retrying.");
    }
    return parsed;
  }

  private save(data: ReceiptFile): void {
    try {
      mkdirSync(path.dirname(this.filePath), { recursive: true });
      const tmp = `${this.filePath}.tmp-${process.pid}`;
      writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
      renameSync(tmp, this.filePath);
    } catch {
      throw new BuzzToolError("RECEIPT_STORE_UNAVAILABLE", "Buzz receipt storage cannot be written; reconcile the existing request ID before retrying.");
    }
  }

  async transact<T>(fn: (data: ReceiptFile) => T): Promise<T> {
    const run = this.queue.then(() => {
      const data = this.load();
      const result = fn(data);
      this.save(data);
      return result;
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  async read<T>(fn: (data: ReceiptFile) => T): Promise<T> {
    return this.queue.then(() => fn(this.load()));
  }
}

export type BuzzToolErrorCode =
  | "IDENTITY_UNAVAILABLE"
  | "RECIPIENT_UNAVAILABLE"
  | "REQUEST_NOT_FOUND"
  | "REPLY_ORIGIN_UNCONFIRMED"
  | "REPLY_ORIGIN_UNAUTHORIZED"
  | "INVALID_WAIT_SCOPE"
  | "INVALID_RECEIVE_SCOPE"
  | "RECEIVE_ROUTE_CHANGED"
  | "REGISTRY_UNAVAILABLE"
  | "REGISTRY_INVALID"
  | "RECEIPT_STORE_UNAVAILABLE"
  | "RECEIPT_STORE_INVALID";

export class BuzzToolError extends Error {
  readonly code: BuzzToolErrorCode;

  constructor(code: BuzzToolErrorCode, message: string) {
    super(message);
    this.name = "BuzzToolError";
    this.code = code;
  }
}

const kindLabels: Record<string, string> = {
  대화: "CHAT", "작업 의뢰": "REQUEST", "계획서": "PLAN", "수신 확인": "ACK",
  "진행 보고": "PROGRESS", "결과 보고": "RESULT", "본 회신": "RESULT", "검증 결과": "VERIFY",
  "장애 보고": "BLOCKED", "승인 요청": "APPROVAL_REQUEST", "인계": "HANDOFF",
};

interface ParsedEnvelope {
  project?: string;
  session?: string;
  to: string;
  from: string;
  kind?: string;
  taskId?: string;
  replyTo?: string;
  compatibility?: true;
  ambiguousReference?: true;
}

/** Parses only envelopes in the canonical buzz-envelope-v1 display format.
 * Returns null for legacy/plain messages. */
function parseEnvelope(content: string): ParsedEnvelope | null {
  // The blank line delimits the signed display metadata from arbitrary body text.
  // A reply with four RF refs has 15 header lines, not 14.
  const lines = content.split("\n", 20);
  const boundary = lines.indexOf("");
  if (boundary < 0 || boundary > 18) return null;
  const metaLines = lines.slice(0, boundary);
  const reFirst = metaLines[0]?.startsWith("RE: ");
  const headerFirstWithRe = !reFirst && /^\[([^\]\/]+)\/([^\]]+)\]\s*$/.test(metaLines[0] ?? "") && metaLines[1]?.startsWith("RE: ");
  const reLine = reFirst ? metaLines[0] : (headerFirstWithRe ? metaLines[1] : undefined);
  const headerLine = reFirst ? metaLines[1] : metaLines[0];
  const bodyOffset = (reFirst || headerFirstWithRe) ? 1 : 0;
  const header = headerLine?.match(/^\[([^\]\/]+)\/([^\]]+)\]\s*$/);
  if (!header || !header[1] || !header[2] ||
      metaLines[bodyOffset + 2] !== "[BUZZ-ENVELOPE-V1]") return null;
  const kindLabel = metaLines[bodyOffset + 1]?.match(/^\[([^\]]+)\]\s/)?.[1];
  if (!kindLabel || !Object.hasOwn(kindLabels, kindLabel)) return null;
  const taskId = metaLines[bodyOffset + 7]?.match(/^경로: [A-Z_]+ \| TASK: (.+)$/)?.[1];
  if (!taskId) return null;
  const parsed: ParsedEnvelope = { to: buzzAgentIdForDisplayName(header[1]), from: buzzAgentIdForDisplayName(header[2]), kind: kindLabels[kindLabel] };
  if (taskId !== "일반 대화") parsed.taskId = taskId;
  const extras = metaLines.slice(bodyOffset + 9);
  if (extras.length > 7) return null;
  // Extras order is fixed: RF refs, then PROJECT, then SESSION, then a
  // single trailing REPLY-TO. Anything else (or out of order) is not a
  // canonical envelope: fail closed.
  let originPhase = 0;
  for (const [index, line] of extras.entries()) {
    const replyTarget = line.match(/^REPLY-TO: ([a-f0-9]{64})$/)?.[1];
    if (replyTarget) {
      if (index !== extras.length - 1 || parsed.replyTo) return null;
      parsed.replyTo = replyTarget;
      continue;
    }
    const project = line.match(/^PROJECT: (\S.*)$/)?.[1]?.trim();
    if (project !== undefined) {
      if (originPhase !== 0 || parsed.project || project.length > 120) return null;
      parsed.project = project;
      originPhase = 1;
      continue;
    }
    const session = line.match(/^SESSION: (\S.*)$/)?.[1]?.trim();
    if (session !== undefined) {
      if (originPhase > 1 || parsed.session || session.length > 120) return null;
      parsed.session = session;
      originPhase = 2;
      continue;
    }
    if (originPhase !== 0) return null;
    if (!/^(RFM|RFMW|RFW|RFWW): [^\r\n]+ \| SHA-256 [a-f0-9]{64}$/.test(line)) return null;
  }
  if (reLine !== undefined && (!parsed.replyTo || reLine !== "RE: " + parsed.taskId)) return null;
  return parsed;
}

function encodeCursor(event: BuzzRawEvent): string {
  return Buffer.from(JSON.stringify({ t: event.created_at, id: event.id }), "utf8").toString("base64url");
}

function decodeCursor(cursor: string | undefined): { t: number; id: string } | null {
  if (!cursor) return null;
  try {
    const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as { t?: unknown; id?: unknown };
    if (typeof parsed.t === "number" && typeof parsed.id === "string") return { t: parsed.t, id: parsed.id };
  } catch {
    // An opaque cursor we cannot decode is treated as "from the start" only
    // when absent; a malformed supplied cursor is rejected below.
    throw new Error("Invalid Buzz cursor");
  }
  throw new Error("Invalid Buzz cursor");
}

export interface OwnerBuzzServiceOptions {
  registryFile: string;
  receiptsFile: string;
  wrapperPath: string;
  transport?: BuzzTransport;
  now?: () => Date;
  pollIntervalMs?: number;
}

export class OwnerBuzzService implements BuzzService {
  private readonly store: ReceiptStore;
  private readonly transport: BuzzTransport;
  private readonly now: () => Date;
  // Process-local hints only; durable receipt and original ACL remain authoritative.
  private readonly receiptWaiters = new Map<string, Set<(state: BuzzReceiptState) => void>>();
  private receiptWaitKey(subject: string, requestId: string): string {
    return JSON.stringify([subject, requestId]);
  }
  private receiptSignal(subject: string, requestId: string, until: "acknowledged" | "replied") {
    const key = this.receiptWaitKey(subject, requestId);
    let resolveSignal!: () => void;
    const signal = new Promise<void>(resolve => { resolveSignal = resolve; });
    const callback = (state: BuzzReceiptState) => {
      if (state === "replied" || (until === "acknowledged" && state === "acknowledged")) resolveSignal();
    };
    const callbacks = this.receiptWaiters.get(key) ?? new Set<(state: BuzzReceiptState) => void>();
    callbacks.add(callback);
    this.receiptWaiters.set(key, callbacks);
    return { signal, close: () => {
      callbacks.delete(callback);
      if (!callbacks.size) this.receiptWaiters.delete(key);
    } };
  }
  // Only process-local read hints from the already authenticated and claimed
  // owner event adapter. A hint does not create a claim, ACK, or execution.
  private readonly inboxWaiters = new Map<string, Set<(eventId: string, createdAt: number) => void>>();

  private inboxSignal(subject: string, queue: string, cursor: ReturnType<typeof decodeCursor>) {
    const key = JSON.stringify([subject, queue]);
    let resolveSignal!: () => void;
    const signal = new Promise<void>(resolve => { resolveSignal = resolve; });
    const callback = (eventId: string, createdAt: number) => {
      if (!cursor || createdAt > cursor.t || (createdAt === cursor.t && eventId > cursor.id)) resolveSignal();
    };
    const callbacks = this.inboxWaiters.get(key) ?? new Set<(eventId: string, createdAt: number) => void>();
    callbacks.add(callback);
    this.inboxWaiters.set(key, callbacks);
    return { signal, close: () => {
      callbacks.delete(callback);
      if (!callbacks.size) this.inboxWaiters.delete(key);
    } };
  }

  /** Internal read hint: caller must already have verified exact admission.
   * Not an MCP tool or a substitute for re-reading the authorized inbox. */
  notifyClaimedInbox(subject: string, queue: string, eventId: string, occurredAt: string): void {
    const createdAt = Date.parse(occurredAt) / 1000;
    if (!hash.safeParse(eventId).success || !Number.isSafeInteger(createdAt) || createdAt < 0 ||
        this.eventQueue(subject) !== queue) return;
    for (const callback of this.inboxWaiters.get(JSON.stringify([subject,queue])) ?? []) {
      callback(eventId,createdAt);
    }
  }

  private registryCache: { mtimeMs: number; data: BuzzRegistry } | null = null;

  constructor(private readonly options: OwnerBuzzServiceOptions) {
    this.store = new ReceiptStore(options.receiptsFile);
    this.transport = options.transport ?? new CliBuzzTransport(options.wrapperPath);
    this.now = options.now ?? (() => new Date());
  }

  /** Eagerly loads (and validates) the registry; used for startup diagnostics. */
  registrySummary(): { agentName: string; channels: number }[] {
    return this.loadRegistry().bindings.map(binding => ({
      agentName: binding.agentName,
      channels: binding.channels.length,
    }));
  }

  private loadRegistry(): BuzzRegistry {
    let stat: ReturnType<typeof statSync>;
    let raw: string;
    try {
      stat = statSync(this.options.registryFile);
      if (this.registryCache && this.registryCache.mtimeMs === stat.mtimeMs) return this.registryCache.data;
      raw = readFileSync(this.options.registryFile, "utf8");
    } catch {
      throw new BuzzToolError("REGISTRY_UNAVAILABLE", "Buzz registry cannot be read.");
    }
    let data: BuzzRegistry;
    try {
      data = registrySchema.parse(JSON.parse(raw));
    } catch {
      throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry JSON or schema is invalid.");
    }
    const subjects = new Set<string>();
    const agentIds = new Set<string>();
    for (const binding of data.bindings) {
      if (subjects.has(binding.subject)) throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry has a duplicate subject binding");
      subjects.add(binding.subject);
      if (agentIds.has(binding.endpoint.agentId)) throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry has a duplicate agent binding");
      agentIds.add(binding.endpoint.agentId);
      if (!binding.channels.includes(binding.channelId)) {
        throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry binding channel is outside its channel ACL");
      }
    }
    const peerIds = new Set<string>();
    for (const peer of data.peers) {
      if (peerIds.has(peer.endpoint.agentId)) throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry has a duplicate peer");
      peerIds.add(peer.endpoint.agentId);
    }
    for (const binding of data.bindings) {
      for (const peerId of binding.peers) {
        if (!peerIds.has(peerId)) throw new BuzzToolError("REGISTRY_INVALID", "Buzz registry binding references an unregistered peer");
      }
    }
    this.registryCache = { mtimeMs: stat.mtimeMs, data };
    return data;
  }

  private bindingFor(subject: string): BuzzBinding {
    const binding = this.loadRegistry().bindings.find(b => b.subject === subject);
    if (!binding) throw new BuzzToolError("IDENTITY_UNAVAILABLE", "Buzz identity is not registered for this caller");
    return binding;
  }

  private peerEndpoint(binding: BuzzBinding, agentId: string): { endpoint: BuzzEndpoint; pubkey: string } {
    if (!binding.peers.includes(agentId)) throw new BuzzToolError("RECIPIENT_UNAVAILABLE", "Recipient is outside the caller's peer ACL");
    const peer = this.loadRegistry().peers.find(p => p.endpoint.agentId === agentId);
    if (!peer) throw new BuzzToolError("RECIPIENT_UNAVAILABLE", "Recipient is not a registered Buzz peer");
    return peer;
  }

  private receiptResult(receipt: BuzzReceiptRecord, deduplicated = false): Record<string, unknown> {
    return {
      state: receipt.state,
      requestId: receipt.requestId,
      messageId: receipt.messageId,
      ...(receipt.eventId ? { eventId: receipt.eventId } : {}),
      ...(deduplicated ? { deduplicated: true } : {}),
      workVerification: "not_established_by_transport",
    };
  }

  /** Persists the receipt before any publish attempt. Returns the stored
   * receipt and whether this call created it. */
  private payloadDigest(envelope: BuzzReceiptRecord["envelope"], body: string): string {
    return createHash("sha256").update(buildBuzzEnvelope(envelope).display+"\n\n"+body).digest("hex");
  }

  private async admit(receipt: BuzzReceiptRecord, body: string, binding: BuzzBinding, recipientPubkey: string): Promise<{ receipt: BuzzReceiptRecord; created: boolean }> {
    return this.store.transact(data => {
      const existing = data.receipts.find(r => r.subject === receipt.subject && r.requestId === receipt.requestId);
      if (existing) {
        if (existing.channelId !== receipt.channelId || existing.replyTo !== receipt.replyTo ||
            existing.envelope.from.agentId !== receipt.envelope.from.agentId ||
            existing.envelope.to.agentId !== receipt.envelope.to.agentId ||
            (existing.senderPubkey !== undefined && existing.senderPubkey !== binding.pubkey) ||
            (existing.recipientPubkey !== undefined && existing.recipientPubkey !== recipientPubkey) ||
            (existing.payloadSha256 !== undefined && existing.payloadSha256 !==
              this.payloadDigest({...receipt.envelope, createdAt:existing.createdAt},body))) {
          throw new Error("Buzz request ID is bound to a different original message");
        }
        // Only a verified failure before spawning the transport is safely
        // retryable. The serialized admission claims it before re-publish.
        if (existing.state === "failed" && existing.retryableBeforePublish === true && existing.payloadSha256) {
          existing.state = "accepted";
          existing.retryableBeforePublish = false;
          existing.updatedAt = this.now().toISOString();
          return {receipt:existing, created:true};
        }
        return { receipt: existing, created: false };
      }
      receipt.payloadSha256=this.payloadDigest(receipt.envelope,body);
      receipt.senderPubkey=binding.pubkey;
      receipt.recipientPubkey=recipientPubkey;
      data.receipts.push(receipt);
      return { receipt, created: true };
    });
  }

  private async setState(subject: string, requestId: string, state: BuzzReceiptState, eventId?: string, retryableBeforePublish = false): Promise<void> {
    await this.store.transact(data => {
      const receipt = data.receipts.find(r => r.subject === subject && r.requestId === requestId);
      if (!receipt) return;
      if (["sent","acknowledged","replied"].includes(receipt.state)) return;
      receipt.state = state;
      receipt.retryableBeforePublish = retryableBeforePublish;
      if (eventId) receipt.eventId = eventId;
      receipt.updatedAt = this.now().toISOString();
    });
  }

  private async publish(record: BuzzReceiptRecord, binding: BuzzBinding, content: string, mentionPubkey: string): Promise<Record<string, unknown>> {
    let eventId: string;
    try {
      ({eventId} = await this.transport.publish({
        agentName:binding.agentName, channelId:record.channelId, content, mentionPubkey,
      }));
    } catch (error) {
      // Only the actual transport spawn ENOENT proves no publication. A
      // receipt persistence failure after publish must never enter this path.
      const code=(error as NodeJS.ErrnoException)?.code;
      await this.setState(record.subject,record.requestId,code==="ENOENT"?"failed":"uncertain",undefined,code==="ENOENT");
      throw error;
    }
    if (!/^[a-f0-9]{64}$/.test(eventId)) {
      await this.setState(record.subject,record.requestId,"uncertain");
      throw new Error("Invalid publish receipt");
    }
    await this.setState(record.subject,record.requestId,"sent",eventId);
    return this.receiptResult({...record,state:"sent",eventId});
  }

  /** Index only exact original publications in an authenticated channel snapshot.
   * The same matcher is used by explicit send retry and receive catch-up. */
  private publicationIndex(events: BuzzRawEvent[], binding: BuzzBinding): Map<string, Set<string>> {
    const byDigest = new Map<string, Set<string>>();
    for (const event of events) {
      if (event.pubkey !== binding.pubkey || !/^[a-f0-9]{64}$/.test(event.id)) continue;
      const digest = createHash("sha256").update(event.content).digest("hex");
      const ids = byDigest.get(digest) ?? new Set<string>();
      ids.add(event.id);
      byDigest.set(digest, ids);
    }
    return byDigest;
  }

  private async reconcilePublication(receipt: BuzzReceiptRecord, binding: BuzzBinding): Promise<Record<string, unknown>> {
    if (!["accepted","uncertain"].includes(receipt.state) || !receipt.payloadSha256 ||
        receipt.senderPubkey !== binding.pubkey) return this.receiptResult(receipt,true);
    const events=await this.transport.fetch({agentName:binding.agentName,channelId:receipt.channelId,limit:200});
    const ids=[...(this.publicationIndex(events,binding).get(receipt.payloadSha256) ?? [])];
    if (ids.length!==1) return {...this.receiptResult(receipt,true),
      reconciliation:ids.length>1?"multiple_matching_events":"publication_unconfirmed"};
    await this.setState(receipt.subject,receipt.requestId,"sent",ids[0]);
    return this.receiptResult({...receipt,state:"sent",eventId:ids[0]},true);
  }

  /**
   * Fixed system sender; must be independently registered and authorized on
   * the recipient's own channel. No approval details leave the broker.
   * This method is not a public tool. Buzz notices only wake the receiver.
   */
  async notifyCommittedApproval(subject: string, event: ApprovalDeliveryEvent): Promise<void> {
    if (event.type !== "approved" || event.acknowledgedAt !== undefined) return;
    const registry = this.loadRegistry();
    const sender = registry.bindings.find(b => b.subject === "system:coka-approval" && b.agentName === "coka-approval");
    const recipient = registry.bindings.find(b => b.subject === subject);
    // Emit bounded, non-sensitive operational reasons instead of silently
    // dropping a committed approval notice. Never fall back to a public channel.
    const blocked = (reason: string): never => {
      console.warn(JSON.stringify({event:"approval_buzz_notice_blocked", reason}));
      // A missing/mismatched route is not successful delivery. The broker
      // retains the authenticated inbox and its bounded backoff; never use
      // a public channel or mark this event delivered.
      throw new Error("approval wake route blocked: " + reason);
    };
    if (!sender) { blocked("system_sender_not_registered"); return; }
    if (!recipient) { blocked("recipient_not_registered"); return; }
    if (sender.subject === subject || sender.channelId !== recipient.channelId ||
        !sender.peers.includes(recipient.endpoint.agentId) ||
        !recipient.peers.includes(sender.endpoint.agentId)) {
      blocked("recipient_channel_acl_mismatch"); return;
    }
    const senderPeer = registry.peers.find(p => p.endpoint.agentId === sender.endpoint.agentId);
    const recipientPeer = registry.peers.find(p => p.endpoint.agentId === recipient.endpoint.agentId);
    if (senderPeer?.pubkey !== sender.pubkey || recipientPeer?.pubkey !== recipient.pubkey) {
      blocked("peer_identity_mismatch"); return;
    }
    // Stable opaque UUID: the existing durable send receipt deduplicates
    // across broker restarts, even if the original send was uncertain.
    const h = createHash("sha256").update(JSON.stringify([subject, event.eventId])).digest("hex");
    const requestId = h.slice(0,8)+"-"+h.slice(8,12)+"-4"+h.slice(13,16)+"-8"+h.slice(17,20)+"-"+h.slice(20,32);
    const receipt = await this.send(sender.subject, {
      recipient: recipient.endpoint.agentId, requestId,
      body: "[COKA_APPROVAL_WAKE_V1] 승인 상태가 변경되었습니다. 원래 인증된 Coka 세션에서 approval_events와 approval_resume을 확인하십시오. 이 알림 자체는 승인 또는 실행 권한이 아닙니다.",
      meta: {kind:"CHAT", title:"Coka 승인 상태 변경 알림", sourceTitle:"Coka approval broker", route:"COKA_NATIVE", refs:[],
        // The original approval ID remains in the authenticated broker.
        // A receiver can match only its own enrolled checkpoint using this
        // domain-separated opaque correlation token; it is not authority.
        taskId:"approval-"+createHash("sha256").update(JSON.stringify(
          ["coka-approval-wake-v1",event.requestId,recipient.pubkey])).digest("hex")},
    });
    const sent = ["sent","acknowledged","replied"].includes(String(receipt.state));
    // "sent" confirms only transport, never ChatGPT activation or execution.
    const result = JSON.stringify({event:"approval_buzz_notice_result",
      transportConfirmed:sent, deduplicated:receipt.deduplicated === true,
      state:sent ? receipt.state : "unconfirmed"});
    if (sent) {
      console.info(result);
    } else {
      // An unconfirmed transport is a retryable failure, not a silent drop:
      // the broker marks the notice delivered only after this resolves, so
      // throwing here is what makes the durable retry fire.
      throw new Error(`approval wake notice transport unconfirmed: ${result}`);
    }
  }

  async send(subject: string, args: { recipient: string; body: string; requestId: string; meta: BuzzMessageMeta; expectedRoute?: { channelId: string; recipientPubkey: string } }): Promise<Record<string, unknown>> {
    const binding = this.bindingFor(subject);
    const peer = this.peerEndpoint(binding, args.recipient);
    // A pinned destination is a precondition, never an ACL or grant.
    // Check before admitting a durable request or publishing any content.
    if (args.expectedRoute && (args.expectedRoute.channelId !== binding.channelId ||
        args.expectedRoute.recipientPubkey !== peer.pubkey)) {
      throw new Error("Registered Buzz route differs from expected route");
    }
    const createdAt = this.now().toISOString();
    const envelopeInput = {
      requestId: args.requestId,
      createdAt,
      from: binding.endpoint,
      to: peer.endpoint,
      meta: args.meta,
    };
    const envelope = buildBuzzEnvelope(envelopeInput);
    const { receipt, created } = await this.admit({
      requestId: args.requestId,
      subject,
      messageId: envelope.messageId,
      createdAt,
      updatedAt: createdAt,
      state: "accepted",
      channelId: binding.channelId,
      envelope: envelopeInput,
    },args.body,binding,peer.pubkey);
    if (!created) return this.reconcilePublication(receipt,binding);
    return this.publish(receipt,binding,`${buildBuzzEnvelope(receipt.envelope).display}\n\n${args.body}`,peer.pubkey);
  }

  async reply(subject: string, args: { eventId: string; body: string; requestId: string; meta: BuzzMessageMeta }): Promise<Record<string, unknown>> {
    const binding = this.bindingFor(subject);
    const existing = await this.store.read(data =>
      data.receipts.find(r => r.subject === subject && r.requestId === args.requestId));
    if (existing) {
      const peer=this.peerEndpoint(binding,existing.envelope.to.agentId);
      const envelope={...existing.envelope,meta:args.meta,replyTo:args.eventId};
      const {receipt,created}=await this.admit({...existing,channelId:binding.channelId,replyTo:args.eventId,envelope},args.body,binding,peer.pubkey);
      if (!created) return this.reconcilePublication(receipt,binding);
      return this.publish(receipt,binding,`${buildBuzzEnvelope(receipt.envelope).display}\n\n${args.body}`,peer.pubkey);
    }

    const events = await this.transport.fetch({ agentName: binding.agentName, channelId: binding.channelId, limit: 200 });
    // Fixed, caller-scoped diagnostics before admission. Never disclose
    // rejected message content or search another channel for the caller.
    const originals = events.filter(e => e.id === args.eventId);
    const original = originals.length === 1 ? originals[0] : undefined;
    if (!original || !original.pubkey) {
      throw new BuzzToolError("REPLY_ORIGIN_UNCONFIRMED", "Exact original not confirmed in the caller's current default-channel snapshot; no new receipt admitted by this lookup.");
    }
    const registry = this.loadRegistry();
    const sender = registry.peers.find(p => p.pubkey === original.pubkey);
    const unauthorized = () => new BuzzToolError("REPLY_ORIGIN_UNAUTHORIZED", "Original reply authorization not confirmed; no new receipt admitted by this lookup.");
    if (!sender || !binding.peers.includes(sender.endpoint.agentId)) throw unauthorized();
    const parsed = parseEnvelope(original.content);
    if (parsed) {
      if (parsed.to !== binding.endpoint.agentId || parsed.from !== sender.endpoint.agentId) {
        throw unauthorized();
      }
    } else {
      if (original.content.includes("[BUZZ-ENVELOPE-V1]")) throw unauthorized();
      const tags = Array.isArray(original.tags) ? (original.tags as unknown[]) : [];
      const mentioned = tags.some(t => Array.isArray(t) && t[0] === "p" && t[1] === binding.pubkey);
      if (!mentioned) throw unauthorized();
    }
    // Revoked or changed binding during I/O cannot authorize a reply.
    const fresh = this.bindingFor(subject);
    if (fresh.agentName !== binding.agentName || fresh.channelId !== binding.channelId ||
        fresh.pubkey !== binding.pubkey || fresh.endpoint.agentId !== binding.endpoint.agentId ||
        !fresh.peers.includes(sender.endpoint.agentId)) throw unauthorized();
    const peer = this.peerEndpoint(binding, sender.endpoint.agentId);
    const createdAt = this.now().toISOString();
    const envelopeInput = {
      requestId: args.requestId,
      createdAt,
      from: binding.endpoint,
      to: peer.endpoint,
      meta: args.meta,
      replyTo: args.eventId,
      ...(parsed?.taskId ? { originalTaskId: parsed.taskId } : {}),
    };
    const envelope = buildBuzzEnvelope(envelopeInput);
    const { receipt, created } = await this.admit({
      requestId: args.requestId,
      subject,
      messageId: envelope.messageId,
      createdAt,
      updatedAt: createdAt,
      state: "accepted",
      channelId: binding.channelId,
      replyTo: args.eventId,
      envelope: envelopeInput,
    },args.body,binding,peer.pubkey);
    if (!created) return this.reconcilePublication(receipt,binding);
    return this.publish(receipt,binding,`${buildBuzzEnvelope(receipt.envelope).display}\n\n${args.body}`,peer.pubkey);
  }

  /** Event extension reads only the exact, registered caller's default channel.
   * The existing owner transport verifies its relay session; this adapter is
   * a second scope check, not a substitute for signed WakeRouter admission. */
  eventQueue(subject: string): string | undefined {
    try {
      const binding=this.bindingFor(subject);
      return binding.endpoint.agentId==="chatgpt" && binding.channels.includes(binding.channelId) ? binding.channelId : undefined;
    } catch { return undefined; }
  }

  private strictEventTags(event: BuzzRawEvent, channel: string, recipient: string): boolean {
    if (!Array.isArray(event.tags)) return false;
    const tags=event.tags as unknown[];
    const channels=tags.filter(t=>Array.isArray(t)&&t[0]==="h");
    return channels.length===1 && (channels[0] as unknown[])[1]===channel &&
      tags.some(t=>Array.isArray(t)&&t[0]==="p"&&t[1]===recipient);
  }

  /** Exact original event evidence; metadata only, no content escapes. */
  async eventRequestEvidence(subject: string, queue: string, eventId: string): Promise<{
    owner:string; queue:string; eventId:string; requestId:string; kind:"REQUEST"; occurredAt:string; taskId:string; senderPubkey:string;
  } | undefined> {
    if (!hash.safeParse(eventId).success || this.eventQueue(subject)!==queue) return undefined;
    const binding=this.bindingFor(subject);
    const snapshot=await this.transport.fetch({agentName:binding.agentName,channelId:queue,limit:200});
    const matches=snapshot.filter(e=>e.id===eventId);
    if (matches.length!==1) return undefined;
    const event=matches[0]!;
    if (!this.strictEventTags(event,queue,binding.pubkey) || event.pubkey===binding.pubkey) return undefined;
    // Match the host's canonical operation_identity scope, not merely a mention.
    const tags=event.tags as unknown[];
    const recipients=tags.filter(t=>Array.isArray(t)&&t[0]==="p");
    if(recipients.length!==1||tags.some(t=>Array.isArray(t)&&t[0]==="e"))return undefined;
    const item=this.verifiedInbound(binding,event);
    if (!item || item.parsed.kind!=="REQUEST" || item.parsed.replyTo || !item.parsed.taskId ||
        !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(item.parsed.taskId) ||
        !event.pubkey || !Number.isSafeInteger(event.created_at) || event.created_at<0) return undefined;
    const head=event.content.split("\n\n",1)[0]?.split("\n")??[];
    const ids=head.filter(l=>l.startsWith("ID: "));
    const m=ids.length===1?ids[0]!.match(/^ID: BZ-\d{6}-\d{6}-([a-f0-9]{32}) \| /):null;
    if(!m?.[1])return undefined;
    const raw=m[1], requestId=raw.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/,"$1-$2-$3-$4-$5");
    if(!uuid.safeParse(requestId).success)return undefined;
    const occurred=new Date(event.created_at*1000);
    if(!Number.isFinite(occurred.getTime()))return undefined;
    // Re-read binding after the asynchronous fetch; revocation/route change
    // cannot turn a stale snapshot into current authorization.
    const fresh=this.bindingFor(subject);
    if(fresh.channelId!==queue || fresh.pubkey!==binding.pubkey || fresh.agentName!==binding.agentName ||
       fresh.endpoint.agentId!=="chatgpt" || !fresh.channels.includes(queue) ||
       !this.verifiedInbound(fresh,event))return undefined;
    return {owner:subject,queue,eventId,requestId,kind:"REQUEST",occurredAt:occurred.toISOString(),taskId:item.parsed.taskId,senderPubkey:event.pubkey};
  }

  /** Verify actual persisted, owner-scoped original-reply receipt AND exact
   * publication in the current relay snapshot. A label or HTTP 2xx is not ACK. */
  async eventReplyEvidence(original:{owner:string;queue:string;eventId:string;requestId:string},
    replyEventId:string,kind:"ACK"|"RESULT"):Promise<boolean> {
    if(!hash.safeParse(replyEventId).success||replyEventId===original.eventId)return false;
    const request=await this.eventRequestEvidence(original.owner,original.queue,original.eventId);
    if(!request||request.requestId!==original.requestId)return false;
    const binding=this.bindingFor(original.owner);
    const receipt=await this.store.read(data=>data.receipts.filter(r=>
      r.subject===original.owner&&r.channelId===original.queue&&r.eventId===replyEventId&&r.replyTo===original.eventId&&
      r.senderPubkey===binding.pubkey&&r.recipientPubkey===request.senderPubkey&&r.envelope.meta.kind===kind&&
      r.envelope.meta.taskId===request.taskId&&r.envelope.originalTaskId===request.taskId&&
      r.envelope.from.agentId===binding.endpoint.agentId&&
      ["sent","acknowledged","replied"].includes(r.state)&&!!r.payloadSha256));
    if(receipt.length!==1)return false;
    const events=await this.transport.fetch({agentName:binding.agentName,channelId:original.queue,limit:200});
    const matching=events.filter(e=>e.id===replyEventId&&e.pubkey===binding.pubkey&&
      this.strictEventTags(e,original.queue,request.senderPubkey)&&
      createHash("sha256").update(e.content).digest("hex")===receipt[0]!.payloadSha256);
    if(matching.length!==1)return false;
    const parsed=parseEnvelope(matching[0]!.content);
    const fresh=this.bindingFor(original.owner);
    return fresh.channelId===original.queue&&fresh.pubkey===binding.pubkey&&
      fresh.peers.includes(receipt[0]!.envelope.to.agentId)&&
      parsed?.replyTo===original.eventId&&parsed.taskId===request.taskId&&parsed.kind===kind&&
      parsed.from===fresh.endpoint.agentId&&parsed.to===receipt[0]!.envelope.to.agentId;
  }

  /** Verified inbound: envelope claims must match the registered pubkey of
   * the claimed sender, on the caller's own channel, addressed to the caller. */
  private inspectInbound(binding: BuzzBinding, event: BuzzRawEvent): {
    reason: "verified" | "sender_key_missing" | "invalid_envelope" | "recipient_mismatch" |
      "sender_unregistered" | "sender_key_mismatch" | "peer_acl_denied";
    item: { event: BuzzRawEvent; from: string; parsed: ParsedEnvelope } | null;
  } {
    if (!event.pubkey) return {reason:"sender_key_missing",item:null};
    let parsed = parseEnvelope(event.content);
    // Presentation is not an authorization contract. Accept addressed natural
    // language and older reply formats as communication only, never REQUEST,
    // approval, or execution evidence. Identity comes from the registered key.
    if (!parsed) {
      const peers = this.loadRegistry().peers.filter(p => p.pubkey === event.pubkey);
      if (peers.length !== 1) return {reason:"invalid_envelope",item:null};
      const from = peers[0]!.endpoint.agentId;
      const to = binding.endpoint.agentId;
      if (!binding.peers.includes(from)) return {reason:"peer_acl_denied",item:null};
      const lines = event.content.split(/\r?\n/, 20);
      const first = lines[0]?.trim() ?? "";
      const second = lines[1]?.trim() ?? "";
      const headerLine = /^RE:\s/i.test(first) ? second : first;
      const header = headerLine.match(/^\[([^\]/]+)\/([^\]]+)\](?:\s|$)/);
      if (header && (buzzAgentIdForDisplayName(header[1]!) !== to ||
          buzzAgentIdForDisplayName(header[2]!) !== from))
        return {reason:"invalid_envelope",item:null};
      const tags = Array.isArray(event.tags) ? event.tags as unknown[] : [];
      if (tags.some(t => Array.isArray(t) && t[0] === "h") &&
          !this.strictEventTags(event,binding.channelId,binding.pubkey))
        return {reason:"invalid_envelope",item:null};
      if (tags.some(t => Array.isArray(t) && t[0] === "p") &&
          !tags.some(t => Array.isArray(t) && t[0] === "p" && t[1] === binding.pubkey))
        return {reason:"invalid_envelope",item:null};
      if (!header && !this.strictEventTags(event,binding.channelId,binding.pubkey))
        return {reason:"invalid_envelope",item:null};
      const task = [first,second].find(l=>/^RE:\s+[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/i.test(l));
      const headerEnd = lines.indexOf("");
      const metadata = headerEnd >= 0 ? lines.slice(0,headerEnd) : [];
      const refs = [...new Set([...metadata.flatMap(l=> {
        const m=l.match(/^REPLY-TO:\s+([a-f0-9]{64})$/i);
        return m?.[1] ? [m[1].toLowerCase()] : [];
      }), ...tags.flatMap(t=>Array.isArray(t)&&t[0]==="e"&&
        typeof t[1]==="string"&&/^[a-f0-9]{64}$/.test(t[1]) ? [t[1]] : [])])];
      parsed = {to,from,kind:"CHAT",compatibility:true,
        ...(task ? {taskId:task.replace(/^RE:\s+/i,"")} : {}),
        ...(refs.length===1 ? {replyTo:refs[0]} : {}),
        ...(refs.length>1 ? {ambiguousReference:true} : {})};
    }
    if (parsed.to !== binding.endpoint.agentId) return {reason:"recipient_mismatch",item:null};
    const sender = this.loadRegistry().peers.find(p => p.endpoint.agentId === parsed.from);
    if (!sender) return {reason:"sender_unregistered",item:null};
    if (sender.pubkey !== event.pubkey) return {reason:"sender_key_mismatch",item:null};
    // Registered is not the same as authorized.
    if (!binding.peers.includes(parsed.from)) return {reason:"peer_acl_denied",item:null};
    return {reason:"verified",item:{event,from:parsed.from,parsed}};
  }

  private verifiedInbound(binding: BuzzBinding, event: BuzzRawEvent): { event: BuzzRawEvent; from: string; parsed: ParsedEnvelope } | null {
    return this.inspectInbound(binding,event).item;
  }

  private async reconcile(subject: string, binding: BuzzBinding, inbound: { event: BuzzRawEvent; from: string; parsed: ParsedEnvelope }[], events: BuzzRawEvent[]): Promise<Map<string,string>> {
    type Inbound = typeof inbound[number];
    const byEventId = new Map<string, Inbound[]>();
    for (const item of inbound) {
      if (!item.parsed.replyTo) continue;
      const matches = byEventId.get(item.parsed.replyTo) ?? [];
      matches.push(item);
      byEventId.set(item.parsed.replyTo, matches);
    }
    const publications = this.publicationIndex(events, binding);
    if (byEventId.size === 0 && publications.size === 0 && !inbound.some(i=>i.parsed.compatibility)) return new Map();
    const committed = await this.store.transact(data => {
      const transitions: {requestId: string; state: BuzzReceiptState}[] = [];
      const related=new Map<string,string>();
      const ambiguous=new Set<string>();
      const observedAt = this.now().toISOString();
      // Recover missing original publication IDs first. A valid RESULT may
      // arrive in the very same snapshot after the send response was lost.
      // No additional fetch, re-publish, or inference from reply text.
      for (const receipt of data.receipts) {
        if (receipt.subject !== subject || receipt.channelId !== binding.channelId ||
            receipt.senderPubkey !== binding.pubkey || !receipt.payloadSha256 ||
            receipt.eventId || !["accepted","uncertain"].includes(receipt.state)) continue;
        const ids = [...(publications.get(receipt.payloadSha256) ?? [])];
        if (ids.length !== 1 || data.receipts.some(other => other !== receipt &&
            other.subject === subject && other.eventId === ids[0])) continue;
        receipt.eventId = ids[0];
        receipt.state = "sent";
        receipt.retryableBeforePublish = false;
        receipt.updatedAt = observedAt;
      }
      for (const receipt of data.receipts) {
        if (receipt.subject !== subject || receipt.channelId!==binding.channelId ||
            (receipt.senderPubkey!==undefined && receipt.senderPubkey!==binding.pubkey) ||
            !receipt.eventId || receipt.envelope.meta.kind === "ACK") continue;
        // Filter every candidate BEFORE choosing a confirmation. A later
        // unrelated reply must never mask a valid ACK for this task.
        const compat = inbound.filter(reply => {
          if (!reply.parsed.compatibility || reply.parsed.ambiguousReference ||
              reply.from !== receipt.envelope.to.agentId ||
              !receipt.recipientPubkey || receipt.recipientPubkey !== reply.event.pubkey ||
              !Number.isSafeInteger(reply.event.created_at) ||
              reply.event.created_at < Math.floor(Date.parse(receipt.createdAt)/1000) ||
              reply.event.created_at > Math.floor(Date.parse(observedAt)/1000) ||
              (reply.parsed.taskId !== undefined && reply.parsed.taskId !== receipt.envelope.meta.taskId)) return false;
          if (reply.parsed.replyTo) return reply.parsed.replyTo === receipt.eventId;
          // Older RE: task-only replies are accepted only when the task identifies
          // one owned publication for the same peer. No guess from prose or time.
          if (!reply.parsed.taskId) return false;
          return data.receipts.filter(other=>other.subject===subject &&
            other.channelId===binding.channelId && other.senderPubkey===binding.pubkey &&
            other.recipientPubkey===reply.event.pubkey && other.eventId &&
            other.envelope.meta.kind!=="ACK" &&
            other.envelope.meta.taskId===reply.parsed.taskId).length===1;
        });
        const matches = [...(byEventId.get(receipt.eventId) ?? []).filter(reply =>
          !reply.parsed.compatibility &&
          reply.from === receipt.envelope.to.agentId &&
          (receipt.recipientPubkey===undefined || receipt.recipientPubkey===reply.event.pubkey) &&
          (reply.parsed.taskId ?? null) === (receipt.envelope.meta.taskId ?? null) &&
          // A correctly linked reply is confirmation even if its display
          // category is not ACK/RESULT. Only explicit outcome kinds advance
          // the result state below.
          reply.parsed.replyTo === receipt.eventId
        ), ...compat];
        if (!matches.length) continue;
        for (const reply of matches) {
          if (related.has(reply.event.id) && related.get(reply.event.id)!==receipt.requestId) {
            ambiguous.add(reply.event.id);
          } else related.set(reply.event.id,receipt.requestId);
        }
        const outcomes=matches.filter(reply=>!reply.parsed.compatibility && (["RESULT","BLOCKED","VERIFY"].includes(reply.parsed.kind??"") ||
          (receipt.envelope.meta.kind==="CHAT" && reply.parsed.kind==="CHAT")));
        const next = outcomes.length ? "replied" : "acknowledged";
        if (receipt.state === "sent" || (receipt.state === "acknowledged" && next === "replied")) {
          if (receipt.state === "sent" && !receipt.firstConfirmationObservedAt) {
            receipt.firstConfirmationObservedAt = observedAt;
            const first = matches.filter(reply => Number.isSafeInteger(reply.event.created_at) &&
              reply.event.created_at >= Math.floor(Date.parse(receipt.createdAt) / 1000) &&
              reply.event.created_at <= Math.floor(Date.parse(observedAt) / 1000))
              .sort((a, b) => a.event.created_at - b.event.created_at || a.event.id.localeCompare(b.event.id))[0];
            if (first) {
              receipt.firstConfirmationEventAt = new Date(first.event.created_at * 1000).toISOString();
              receipt.firstConfirmationEventId = first.event.id;
            }
          }
          if (next==="replied") {
            const result=outcomes.sort((a,b)=>a.event.created_at-b.event.created_at || a.event.id.localeCompare(b.event.id))[0];
            if (result) {receipt.resultEventId=result.event.id;receipt.resultKind=result.parsed.kind;}
          }
          receipt.state = next;
          receipt.updatedAt = observedAt;
          transitions.push({requestId: receipt.requestId, state: next});
        }
      }
      for (const id of ambiguous) related.delete(id);
      return {related, transitions};
    });
    // Notify only after the receipt transaction has persisted successfully.
    for (const change of committed.transitions) {
      for (const callback of this.receiptWaiters.get(this.receiptWaitKey(subject, change.requestId)) ?? []) {
        callback(change.state);
      }
    }
    return committed.related;
  }

  async receive(subject: string, args: { cursor?: string; limit: number; diagnoseEventId?: string; describeRoute?: boolean }): Promise<Record<string, unknown>> {
    const initial = this.bindingFor(subject);
    if (args.describeRoute === true) {
      if (args.cursor !== undefined || args.diagnoseEventId !== undefined) {
        throw new BuzzToolError("INVALID_RECEIVE_SCOPE", "Route description cannot be combined with a cursor or event diagnosis.");
      }
      // Only the authenticated caller's own binding and permitted canonical
      // peer IDs. This is registry evidence, not relay membership or delivery.
      return {route: {
        agentId: initial.endpoint.agentId,
        defaultChannelId: initial.channelId,
        permittedPeerIds: [...new Set(initial.peers)].sort(),
        evidence: "registered_caller_acl",
        relayMembership: "not_verified",
        delivery: "not_established_by_route_description",
      }};
    }
    if (args.diagnoseEventId !== undefined &&
        (args.cursor !== undefined || !hash.safeParse(args.diagnoseEventId).success)) {
      throw new BuzzToolError("INVALID_RECEIVE_SCOPE", "Use an exact event ID without an inbox cursor for diagnosis.");
    }
    const cursor = decodeCursor(args.cursor);
    const events = await this.transport.fetch({ agentName: initial.agentName, channelId: initial.channelId, limit: 200 });
    // Recheck the caller binding after I/O: a stale snapshot cannot grant access.
    const binding = this.bindingFor(subject);
    if (binding.agentName !== initial.agentName || binding.channelId !== initial.channelId ||
        binding.pubkey !== initial.pubkey || binding.endpoint.agentId !== initial.endpoint.agentId) {
      throw new BuzzToolError("RECEIVE_ROUTE_CHANGED", "Buzz receive binding changed during lookup.");
    }
    if (args.diagnoseEventId !== undefined) {
      // Only a supplied exact ID in the existing default channel with explicit
      // recipient scope may disclose a fixed reason. No rejected message data,
      // other event IDs, peer identities, cursor advance or receipt mutation.
      const matches = events.filter(event=>event.id===args.diagnoseEventId);
      const event = matches.length===1 ? matches[0] : undefined;
      const reason = event && event.pubkey !== binding.pubkey &&
        this.strictEventTags(event,binding.channelId,binding.pubkey)
        ? this.inspectInbound(binding,event).reason : "not_in_snapshot_or_scope_unconfirmed";
      return {diagnostic:{reason,scope:"caller_default_channel_exact_event",
        coverage:"latest_200_events_only",delivery:"not_established_by_diagnostic",
        workVerification:"not_established_by_transport"}};
    }
    const verified: { event: BuzzRawEvent; from: string; parsed: ParsedEnvelope }[] = [];
    for (const event of events) {
      const item = this.verifiedInbound(binding, event);
      if (item) verified.push(item);
    }
    // Use the existing receipt transaction for exact original request
    // correlation. No extra ledger or remote fetch.
    const related=await this.reconcile(subject,binding,verified,events);
    const after = verified.filter(({ event }) =>
      !cursor || event.created_at > cursor.t || (event.created_at === cursor.t && event.id > cursor.id));
    const page = after.slice(0, args.limit);
    const last = page.length > 0 ? page[page.length - 1] : undefined;
    return {
      messages: page.map(({ event, from, parsed }) => ({
        eventId: event.id,
        from,
        createdAt: new Date(event.created_at * 1000).toISOString(),
        content: event.content,
        kind:parsed.kind,taskId:parsed.taskId,replyTo:parsed.replyTo,
        ...(parsed.compatibility ? {classification:"unclassified_message"} : {}),
        ...(related.has(event.id)?{relatedRequestId:related.get(event.id)}:{}),
      })),
      nextCursor: last ? encodeCursor(last.event) : (args.cursor ?? null),
    };
  }

  async wait(subject: string, args: { cursor?: string; limit: number; waitMs: number; requestId?: string; until?: "acknowledged" | "replied" }): Promise<Record<string, unknown>> {
    // Existing relay WebSocket sentinel owns background notification. This
    // MCP call runs only in an active client turn. An enrolled owner callback
    // may shorten an inbox wait; it cannot start an agent or authorize work.
    if ((args.requestId !== undefined && args.cursor !== undefined) ||
        (args.requestId === undefined && args.until !== undefined)) {
      throw new BuzzToolError("INVALID_WAIT_SCOPE", "Use an inbox cursor or an owned requestId; until requires requestId.");
    }
    const deadline = Date.now() + Math.max(0, Math.min(args.waitMs, 20_000));
    if (args.requestId !== undefined) {
      const requestId = args.requestId;
      const until = args.until ?? "replied";
      // status() checks the caller's own durable receipt and the exact
      // still-authorized original route. Unrelated inbox cursors are not
      // consumed; neither this function nor status publishes anything.
      const outcome = (receipt: Record<string, unknown>) => {
        if (receipt.refreshStatus === "route_changed" || receipt.refreshStatus === "unavailable") return "blocked";
        if (receipt.state === "uncertain" || receipt.state === "accepted") return "reconcile_required";
        if (receipt.state === "failed") return "failed";
        if (receipt.state === "replied" ||
            (until === "acknowledged" && receipt.state === "acknowledged")) return "matched";
        return null;
      };
      const result = (receipt: Record<string, unknown>, waitOutcome: string, earlyReturn?: string) => ({
        waitMode: "bounded_snapshot", chatWake: "not_supported_by_this_tool",
        requestId, until, waitOutcome, receipt,
        ...(earlyReturn ? {earlyReturn} : {}),
      });
      const waiter = this.receiptSignal(subject, requestId, until);
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const first = await this.status(subject, { requestId, readReply: true });
        const firstOutcome = outcome(first);
        if (firstOutcome !== null) return result(first, firstOutcome);
        const remaining = deadline - Date.now();
        if (remaining <= 0) return result(first, "timeout");
        const trigger = await Promise.race([
          waiter.signal.then(() => "local_receipt_change" as const),
          new Promise<"deadline">(resolve => { timer = setTimeout(() => resolve("deadline"), remaining); }),
        ]);
        if (timer !== undefined) clearTimeout(timer);
        const second = await this.status(subject, { requestId, readReply: true });
        return result(second, outcome(second) ?? "timeout", trigger === "local_receipt_change" ? trigger : undefined);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        waiter.close();
      }
    }
    const binding = this.bindingFor(subject);
    const waiter = this.inboxSignal(subject, binding.channelId, decodeCursor(args.cursor));
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const first = await this.receive(subject, args);
      if ((first.messages as unknown[]).length > 0) return first;
      const remaining = deadline - Date.now();
      if (remaining <= 0) return first;
      const trigger = await Promise.race([
        waiter.signal.then(() => "owner_event_hint" as const),
        new Promise<"deadline">(resolve => { timer = setTimeout(() => resolve("deadline"), remaining); }),
      ]);
      if (timer !== undefined) clearTimeout(timer);
      // A hint cannot broaden the original caller/route. Always re-read
      // through the existing authenticated transport and inbound filter.
      const fresh = this.bindingFor(subject);
      if (fresh.agentName !== binding.agentName || fresh.channelId !== binding.channelId ||
          fresh.pubkey !== binding.pubkey || fresh.endpoint.agentId !== binding.endpoint.agentId) {
        throw new BuzzToolError("RECEIVE_ROUTE_CHANGED", "Buzz wait binding changed during lookup.");
      }
      const second = await this.receive(subject,args);
      return trigger === "owner_event_hint" ? {...second,earlyReturn:trigger} : second;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      waiter.close();
    }
  }

  async status(subject: string, args: { requestId: string; readReply?: boolean }): Promise<Record<string, unknown>> {
    const binding = this.bindingFor(subject);
    const readReceipt = () => this.store.read(data =>
      data.receipts.find(r => r.subject === subject && r.requestId === args.requestId));
    let receipt = await readReceipt();
    if (!receipt) throw new BuzzToolError("REQUEST_NOT_FOUND", "Unknown Buzz request ID for this caller");
    // Refresh only the exact existing receipt's original, still-authorized route.
    // Never publish, change identities or search arbitrary channels here.
    let refreshStatus: "not_needed" | "checked" | "unavailable" | "route_changed" = "not_needed";
    let reply: Record<string, unknown> | undefined;
    if (receipt.eventId && ["sent", "acknowledged", "replied"].includes(receipt.state)) {
      const original = receipt;
      const authorized = (b: BuzzBinding) =>
        b.channels.includes(original.channelId) &&
        b.endpoint.agentId === original.envelope.from.agentId &&
        original.senderPubkey === b.pubkey &&
        b.peers.includes(original.envelope.to.agentId) &&
        !!original.recipientPubkey &&
        this.loadRegistry().peers.some(p =>
          p.endpoint.agentId === original.envelope.to.agentId && p.pubkey === original.recipientPubkey);
      if (!authorized(binding)) refreshStatus = "route_changed";
      // Default status is cheap; exact active wait may recover the original
      // result body even if another call already committed its terminal receipt.
      else if (original.state !== "replied" || (args.readReply === true && !!original.resultEventId)) {
        let events: BuzzRawEvent[] | undefined;
        try {
          events = await this.transport.fetch({
            agentName: binding.agentName, channelId: original.channelId, limit: 200,
          });
        } catch { refreshStatus = "unavailable"; }
        if (events) {
          const fresh = this.bindingFor(subject);
          if (fresh.agentName !== binding.agentName || !authorized(fresh)) refreshStatus = "route_changed";
          else {
            const route = { ...fresh, channelId: original.channelId };
            const inbound = events.flatMap(event => {
              if (route.channelId !== fresh.channelId && !this.strictEventTags(event, route.channelId, fresh.pubkey)) return [];
              const item = this.verifiedInbound(route, event);
              return item ? [item] : [];
            });
            // The original publication is already known. Do not recover unrelated
            // uncertain publications from this targeted reply-only lookup.
            const related = await this.reconcile(subject, route, inbound, []);
            receipt = (await readReceipt()) ?? original;
            const matched = inbound.filter(item =>
              related.get(item.event.id) === args.requestId &&
              (item.event.id === receipt!.resultEventId ||
                (args.readReply === true && item.parsed.compatibility &&
                 item.event.id === receipt!.firstConfirmationEventId && !receipt!.resultEventId)));
            if (matched.length === 1) {
              const item = matched[0]!;
              reply = { eventId: item.event.id, from: item.from, kind: item.parsed.kind,
                taskId: item.parsed.taskId, replyTo: item.parsed.replyTo,
                content: item.event.content,
                ...(item.parsed.compatibility ? {classification:"unclassified_reply",workVerification:"not_established_by_transport"} : {}) };
            }
            refreshStatus = "checked";
          }
        }
      }
    }
    // Transport status never establishes a recipient wake, model execution,
    // or completed work. Fixed stage labels make the next missing proof
    // explicit without redispatching or interpreting untrusted reply prose.
    const deliveryStage = refreshStatus === "route_changed" ? "route_reconciliation_required"
      : refreshStatus === "unavailable" ? "transport_read_unavailable"
      : receipt.state === "replied" ? (reply ? "peer_result_readback_verified" : "peer_result_recorded")
      : receipt.state === "acknowledged" ? "peer_confirmation_recorded"
      : receipt.state === "sent" ? "published_peer_confirmation_missing"
      : receipt.state === "failed" ? "publication_failed"
      : "publication_reconciliation_required";
    return {
      refreshStatus,
      deliveryEvidence: {
        stage: deliveryStage,
        snapshotCoverage: refreshStatus === "checked" ? "latest_200_events_only" : "not_established",
        recipientWake: "not_established_by_transport",
        recipientExecution: "not_established_by_transport",
        automaticReplay: false,
      },
      ...(reply ? { reply } : {}),
      ...(args.readReply === true && receipt.state === "replied" ? {replyReadback:
        reply ? "verified" : refreshStatus === "route_changed" || refreshStatus === "unavailable"
          ? refreshStatus : receipt.resultEventId ? "not_in_snapshot" : "not_recorded"} : {}),
      ...this.receiptResult(receipt),
      createdAt: receipt.createdAt,
      updatedAt: receipt.updatedAt,
      // Exact original, owner-scoped binding for registered continuation.
      // A transport result remains communication, not work verification.
      channelId: receipt.channelId,
      kind: receipt.envelope.meta.kind,
      ...(receipt.envelope.meta.taskId ? { taskId: receipt.envelope.meta.taskId } : {}),
      ...(receipt.recipientPubkey ? { recipientPubkey: receipt.recipientPubkey } : {}),
      ...(receipt.firstConfirmationObservedAt ? { firstConfirmationObservedAt: receipt.firstConfirmationObservedAt } : {}),
      ...(receipt.firstConfirmationEventAt ? { firstConfirmationEventAt: receipt.firstConfirmationEventAt } : {}),
      ...(receipt.firstConfirmationEventId ? { firstConfirmationEventId: receipt.firstConfirmationEventId } : {}),
      ...(receipt.replyTo ? { replyTo: receipt.replyTo } : {}),
      ...(receipt.resultEventId ? {resultEventId:receipt.resultEventId,resultKind:receipt.resultKind} : {}),
      workVerification: "not_established_by_transport",
    };
  }
}
