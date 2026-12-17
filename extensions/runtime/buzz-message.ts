/** Buzz v1 envelope candidate. Transport-owner registry is authoritative.
 * This is a pure formatter/validator, not a sender, scheduler or authorization.
 */
import * as z from "zod/v4";

const line = (max: number) => z.string().trim().min(1).max(max)
  .refine(s => !/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(s), "Single readable line required");
const stableId = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/);
const agent = z.string().regex(/^[a-zA-Z0-9가-힣_-]{1,40}$/);
const hash = z.string().regex(/^[a-f0-9]{64}$/);
export const messageKinds = ["CHAT", "REQUEST", "PLAN", "ACK", "PROGRESS", "RESULT", "VERIFY", "BLOCKED", "APPROVAL_REQUEST", "HANDOFF"] as const;
export const routes = ["CHAT", "COKA_NATIVE", "CPAA", "CPAAR", "AGY", "AGYR", "CODEX", "CLAUDE", "HERMES", "MANUAL"] as const;
const refSchema = z.object({
  kind: z.enum(["RFM", "RFMW", "RFW", "RFWW"]),
  basename: z.string().max(180).regex(/^(plan|walkthrough)-\d{10}-[a-zA-Z0-9가-힣][a-zA-Z0-9가-힣_-]*\.md$/u),
  sha256: hash,
}).strict().superRefine((r, ctx) => {
  const plan = r.kind === "RFM" || r.kind === "RFW";
  if (r.basename.startsWith("plan-") !== plan) ctx.addIssue({ code: "custom", message: "RF document type mismatch" });
});
export const messageMeta = z.object({
  title: line(120),
  sourceTitle: line(120),
  kind: z.enum(messageKinds),
  route: z.enum(routes),
  taskId: stableId.optional(),
  // Origin labeling (CHATGPT-ORIGIN-LABELING-POLICY): which project and
  // chat session a message came from. Optional in the schema so legacy
  // senders keep working; the renderer always prints both lines ("none"
  // when undeclared) so receivers never guess provenance.
  project: line(120).optional(),
  session: line(120).optional(),
  refs: z.array(refSchema).max(4).default([]),
}).strict().superRefine((m, ctx) => {
  if (m.kind !== "CHAT" && !m.taskId) ctx.addIssue({ code: "custom", message: "Non-chat messages require a stable taskId" });
  if (m.kind === "PLAN" && !m.refs.some(r => r.kind === "RFM" || r.kind === "RFW"))
    ctx.addIssue({ code: "custom", message: "PLAN requires a canonical plan hash reference" });
  // A result message is a report, not a completion attestation. Walkthrough
  // references are optional for ordinary collaboration; validate any supplied
  // reference and let the actual workflow verifier establish completion.
});
export type BuzzMessageMeta = z.infer<typeof messageMeta>;
export const device = z.object({
  id: stableId,
  label: line(80),
  kind: z.enum(["MAC_MINI", "WINDOWS_PC", "LAPTOP", "CLOUD", "VM", "OTHER", "UNKNOWN"]),
}).strict();
export const endpoint = z.object({
  agentId: agent,
  agentLabel: line(80),
  device: device.nullable(),
}).strict();
export type BuzzEndpoint = z.infer<typeof endpoint>;
const envelopeInput = z.object({
  requestId: z.uuid(),
  createdAt: z.iso.datetime(),
  from: endpoint,
  to: endpoint,
  // Actual worker device is attached only by a verified execution receipt.
  executionDevice: device.optional(),
  meta: messageMeta,
  replyTo: hash.optional(),
  // Reply taskId must come from the already-authorized original event.
  originalTaskId: stableId.optional(),
}).strict();

const kindLabels: Record<typeof messageKinds[number], string> = {
  CHAT: "대화", REQUEST: "작업 의뢰", PLAN: "계획서", ACK: "수신 확인",
  PROGRESS: "진행 보고", RESULT: "결과 보고", VERIFY: "검증 결과",
  BLOCKED: "장애 보고", APPROVAL_REQUEST: "승인 요청", HANDOFF: "인계",
};

/** Standard [to/from] vocabulary (STANDARD-TOFROM-v1): the display prefix
 * uses these names, never raw agentIds. The reverse mapping is exported for
 * the parser in buzz-service.ts; keep both directions in sync here. */
export const agentDisplayNames: Record<string, string> = {
  muse: "김비서",
};
export const buzzAgentDisplayName = (agentId: string): string =>
  agentDisplayNames[agentId] ?? agentId;
export const buzzAgentIdForDisplayName = (name: string): string =>
  Object.entries(agentDisplayNames).find(([, display]) => display === name)?.[0] ?? name;

/** Invoke only after principal/peer binding and receipt lookup in the owner
 * service. createdAt is the durable first-admission UTC timestamp. Preserve it
 * on retry. Never accept from/to/device/createdAt from free-form tool inputs.
 */
export function buildBuzzEnvelope(input: z.input<typeof envelopeInput>) {
  const e = envelopeInput.parse(input);
  if (e.replyTo && e.originalTaskId !== e.meta.taskId) throw new Error("Reply task mismatch");
  if (!e.replyTo && e.originalTaskId) throw new Error("Original task requires reply event");
  const kst = new Date(Date.parse(e.createdAt) + 9 * 3600000).toISOString();
  const stamp = kst.slice(2, 10).replace(/-/g, "") + "-" + kst.slice(11, 19).replace(/:/g, "");
  const messageId = "BZ-" + stamp + "-" + e.requestId.replace(/-/g, "");
  const fromDevice = e.from.device?.label ?? "미확인";
  const toDevice = e.to.device?.label ?? "미확인";
  // Keep legacy routing header and RE: line in their original positions.
  // Publish only through approved peers; no implicit broadcast.
  const prefix = "[" + buzzAgentDisplayName(e.to.agentId) + "/" + buzzAgentDisplayName(e.from.agentId) + "]";
  const header = e.replyTo && e.meta.taskId ? "RE: " + e.meta.taskId + "\n" + prefix : prefix;
  const display = [
    header,
    "[" + kindLabels[e.meta.kind] + "] " + e.meta.title,
    "[BUZZ-ENVELOPE-V1]", // reserved marker: legacy dispatcher must not fan out
    "ID: " + messageId + " | " + kst.slice(0, 19).replace("T", " ") + " KST",
    "FROM: " + e.from.agentLabel + " @ " + fromDevice,
    "TO: " + e.to.agentLabel + " @ " + toDevice,
    "발신 제목: " + e.meta.sourceTitle,
    "경로: " + e.meta.route + " | TASK: " + (e.meta.taskId ?? "일반 대화"),
    "실행 장치: " + (e.executionDevice?.label ?? "미확인/해당 없음"),
    ...e.meta.refs.map(r => r.kind + ": " + r.basename + " | SHA-256 " + r.sha256),
    "PROJECT: " + (e.meta.project ?? "none"),
    "SESSION: " + (e.meta.session ?? "none"),
    ...(e.replyTo ? ["REPLY-TO: " + e.replyTo] : []),
  ].join("\n");
  return { schema: "buzz-envelope-v1" as const, ...e, messageId,
    display, trust: "communication-only" as const };
}

/** Presentation only, derived from a receipt already scoped to the viewer by
 * the existing owner service. Never expose the body, private identity key,
 * arbitrary link, or report completion from transport success.
 */
export function buzzDashboardRow(input: z.input<typeof envelopeInput>, receipt: {
  state: "accepted" | "sent" | "acknowledged" | "replied" | "uncertain" | "failed";
  eventId?: string;
}) {
  const e = buildBuzzEnvelope(input);
  const r = z.object({ state: z.enum(["accepted", "sent", "acknowledged", "replied", "uncertain", "failed"]),
    eventId: hash.optional() }).strict().parse(receipt);
  return {
    id: e.messageId, createdAt: e.createdAt, kind: e.meta.kind,
    kindLabel: kindLabels[e.meta.kind], title: e.meta.title, sourceTitle: e.meta.sourceTitle,
    route: e.meta.route, taskId: e.meta.taskId ?? null,
    project: e.meta.project ?? null, session: e.meta.session ?? null,
    from: e.from, to: e.to, executionDevice: e.executionDevice ?? null,
    deliveryState: r.state, eventId: r.eventId ?? null, replyTo: e.replyTo ?? null,
    refs: e.meta.refs, workVerification: "not_established_by_transport" as const,
  };
}
