import {CapabilityPolicyEngine,classifyAuthorityTier,type CapabilityRequest} from "./capability-policy.js";
import {getPolicyProfile} from "./policy-profiles.js";
import {principalPolicyForSubject,principalApprovalEligible,principalApprovalProfile} from "./principal-policy.js";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import express from "express";
import type { Express } from "express";
import path from "node:path";
import type { ApprovalBroker } from "./approval-broker.js";
import { describeApprovalRequest } from "./approval-broker.js";
import { confirmBrowserPairing } from "./operator-browser-pairing.js";

export interface TelegramTotpSettings {
  seed: Buffer;
  bridgeKey: string;
  allowedChatIds: Set<string>;
}

const ALLOWED_CAPABILITIES = new Set([
  "workspace.read", "workspace.write", "workspace.exec",
  "host.read", "host.write", "host.exec",
  "tradingview.app", "tradingview.cdp", "loopback.http",
  "package.install", "destructive.fs",
]);
const STEP_MS = 30_000;

function decodeBase32(text: string): Buffer {
  const upper = text.replace(/[ -]/g, "").toUpperCase();
  if (!/^[A-Z2-7]{32,128}$/.test(upper)) {
    throw new Error("MCP_TELEGRAM_TOTP_SECRET must be a valid 32-128 character Base32 secret");
  }
  let buffer = 0, bits = 0;
  const bytes: number[] = [];
  for (const char of upper) {
    const value = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(char);
    buffer = (buffer << 5 | value) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 255);
    }
  }
  if (bytes.length < 20) throw new Error("TOTP seed must contain at least 160 bits");
  return Buffer.from(bytes);
}

export function loadTelegramTotpSettings(env: NodeJS.ProcessEnv = process.env): TelegramTotpSettings | undefined {
  if (env.MCP_TELEGRAM_TOTP_ENABLED !== "true") return undefined;
  const seed = decodeBase32(env.MCP_TELEGRAM_TOTP_SECRET || "");
  const bridgeKey = env.MCP_TELEGRAM_APPROVAL_BRIDGE_KEY?.trim() || "";
  if (bridgeKey.length < 32 || bridgeKey.length > 512) throw new Error("Invalid Telegram approval bridge key length");
  if ([env.MCP_OAUTH_APPROVAL_KEY, env.MCP_AUTH_TOKEN, env.MCP_BACKEND_HEALTH_KEY].some(x => x && x === bridgeKey)) {
    throw new Error("Telegram bridge key must be distinct from other service credentials");
  }
  const raw = env.MCP_TELEGRAM_APPROVAL_CHAT_IDS || "";
  const ids = raw.split(",").map(x => x.trim());
  if (ids.length === 0 || ids.some(x => !/^[1-9][0-9]{3,19}$/.test(x))) {
    throw new Error("Explicit private Telegram chat IDs are required");
  }
  return {seed, bridgeKey, allowedChatIds: new Set(ids)};
}

function hotp(seed: Buffer, counter: number): string {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const hmac = createHmac("sha1", seed).update(message).digest();
  const index = hmac[hmac.length - 1]! & 15;
  const value = (hmac.readUInt32BE(index) & 0x7fffffff) % 1_000_000;
  return String(value).padStart(6, "0");
}

function sameCode(a: string, b: string): boolean {
  return a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));
}

export function approvalTtlAndUses(request: CapabilityRequest): { ttlMs: number; maxUses: number; isSession: boolean } {
  // A protected Coka release is single-use even when ordinary sessions reuse grants.
  const isSession = request.task !== "coka.release" && Boolean(
    request.workflowId ||
    process.env.COKA_SESSION_GRANT_DEFAULT === "true"
  );
  return {
    ttlMs: 60 * 60_000,
    maxUses: isSession ? 100 : 1,
    isSession,
  };
}

export class TelegramTotpVerifier {
  private consumedCounters = new Set<number>();
  private attempts = new Map<string, { count: number; expiresAt: number }>();

  constructor(private readonly settings: TelegramTotpSettings, private readonly broker?: ApprovalBroker) {}

  verify(requestId: string, otp: string, now = Date.now()): boolean {
    const slot = Math.floor(now / STEP_MS);
    const rate = this.broker?.otpRate(requestId) ?? this.attempts.get(requestId);
    if (rate && rate.expiresAt > now && rate.count >= 5) return false;
    if (!/^[0-9]{6}$/.test(otp)) return false;
    const match = [slot - 1, slot, slot + 1].find(counter =>
      counter >= 0 && !this.consumedCounters.has(counter) && !this.broker?.otpCounterConsumed(counter) &&
      sameCode(otp, hotp(this.settings.seed, counter)),
    );
    if (match === undefined) {
      const failed = {count: (rate?.expiresAt && rate.expiresAt > now ? rate.count : 0) + 1, expiresAt: now + 300_000};
      this.attempts.set(requestId, failed);
      this.broker?.recordOtpAttempt(requestId, failed);
      return false;
    }
    this.broker?.recordOtpCounter(requestId, match);
    this.consumedCounters.add(match);
    for (const counter of this.consumedCounters) if (counter < slot - 2) this.consumedCounters.delete(counter);
    this.attempts.delete(requestId);
    return true;
  }

  verifyBatch(requestIds: string[], otp: string, now = Date.now()): boolean {
    if (!requestIds.length || requestIds.length > 5) return false;
    for (const requestId of requestIds) {
      const rate = this.broker?.otpRate(requestId) ?? this.attempts.get(requestId);
      if (rate && rate.expiresAt > now && rate.count >= 5) return false;
    }
    if (!/^[0-9]{6}$/.test(otp)) return false;
    const slot = Math.floor(now / STEP_MS);
    const match = [slot - 1, slot, slot + 1].find(counter =>
      counter >= 0 && !this.consumedCounters.has(counter) && !this.broker?.otpCounterConsumed(counter) &&
      sameCode(otp, hotp(this.settings.seed, counter)),
    );
    if (match === undefined) {
      for (const requestId of requestIds) {
        const rate = this.broker?.otpRate(requestId) ?? this.attempts.get(requestId);
        const failed = {count: (rate?.expiresAt && rate.expiresAt > now ? rate.count : 0) + 1, expiresAt: now + 300_000};
        this.attempts.set(requestId, failed);
        this.broker?.recordOtpAttempt(requestId, failed);
      }
      return false;
    }
    this.broker?.recordOtpCounter(requestIds[0]!, match);
    this.consumedCounters.add(match);
    for (const counter of this.consumedCounters) if (counter < slot - 2) this.consumedCounters.delete(counter);
    for (const requestId of requestIds) this.attempts.delete(requestId);
    return true;
  }
}

function bearerMatches(header: string | undefined, expected: string): boolean {
  const match = /^Bearer ([^\s]+)$/.exec(header ?? "");
  const supplied = match?.[1] ?? "";
  return supplied.length === expected.length && timingSafeEqual(Buffer.from(supplied), Buffer.from(expected));
}

export function renewableScopeAllowed(request:CapabilityRequest):boolean{
  try{
    if(principalPolicyForSubject(request.subjectId)&&!principalApprovalEligible(request))return false;
    if(request.workflowId&&(!request.profileId||!request.planId||!/^[a-f0-9]{64}$/i.test(request.planSha256??"")||(!request.path?.trim()&&!request.taskScope?.paths.length)))return false;
    const engine=new CapabilityPolicyEngine(principalApprovalProfile(request.subjectId,getPolicyProfile(request.profileId??"coka-base")));
    const capabilities=request.taskScope?.capabilities??[request.capability];
    const paths=request.taskScope?.paths??[request.path];
    if(!capabilities.every(cap=>ALLOWED_CAPABILITIES.has(cap)))return false;
    for(const capability of capabilities)for(const target of paths){
      const commands=capability.endsWith(".exec")?request.taskScope?.commandSpecs??(request.command?[request.command]:[]):[undefined];
      const networks=["loopback.http","tradingview.cdp"].includes(capability)?request.taskScope?.networkTargets??(request.networkTarget?[request.networkTarget]:[]):[undefined];
      if(!commands.length||!networks.length)return false;
      for(const command of commands)for(const networkTarget of networks){
        const decision=engine.evaluatePreview({...request,capability,path:target,command,networkTarget}).decision;
        if(decision!=="APPROVAL_REQUIRED"&&!(capability==="host.read"&&decision==="ALLOW"))return false;
      }
    }
    return engine.evaluatePreview(request).decision==="APPROVAL_REQUIRED";
  }catch{return false;}
}

export function registerTelegramTotpRoutes(app: Express, broker: ApprovalBroker,
  settings: TelegramTotpSettings | undefined = loadTelegramTotpSettings(), stateFile?: string): void {
  if (!settings) return; // opt-in only; never alter existing web approval
  broker.otpEnabled = true;
  if (stateFile) broker.configurePersistence(path.resolve(stateFile), settings.bridgeKey);
  const verifier = new TelegramTotpVerifier(settings, broker);
  app.post("/internal/telegram-totp-approval", express.json({limit: "2kb"}), (req, res) => {
    res.set({"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"});
    if (!bearerMatches(req.headers.authorization, settings.bridgeKey)) {
      console.info(JSON.stringify({event:"telegram_approval",channel:"telegram-totp",outcome:"bridge_auth_denied"}));
      res.status(401).json({status: "denied"}); return;
    }
    const { requestId, chatId, decision, otp, scopeDigest, subjectId, projectId, path: targetPath, command, reason } = req.body ?? {};
    if (decision === "request_ssh_approval") {
      const allowedSubjects = new Set(["ssh:win-to-mac", "ssh:mac-to-win"]);
      if (
        typeof subjectId !== "string" || !allowedSubjects.has(subjectId) ||
        typeof projectId !== "string" || !projectId.trim() || projectId.length > 128 ||
        typeof targetPath !== "string" || !targetPath.trim() || targetPath.length > 1024 ||
        !command || typeof command !== "object" || typeof command.executable !== "string" || !Array.isArray(command.args)
      ) {
        res.status(400).json({status: "invalid_ssh_approval_request"}); return;
      }
      const cmdArgs = command.args.map((a: unknown) => String(a));
      const capReq: CapabilityRequest = {
        subjectId,
        providerLabel: subjectId === "ssh:win-to-mac" ? "Windows→Mac SSH" : "Mac→Windows SSH",
        projectId: projectId.trim(),
        profileId: "coka-base",
        capability: "host.exec",
        task: "project.exec",
        path: targetPath.trim(),
        command: { executable: command.executable, args: cmdArgs },
        reason: typeof reason === "string" && reason.trim() ? reason.trim().slice(0, 240) : `${subjectId} ${projectId}: ${command.executable}`,
      };
      if (!renewableScopeAllowed(capReq)) {
        res.status(403).json({status: "scope_denied"}); return;
      }
      const pending = broker.requestApproval(capReq);
      res.json({status: "pending", requestId: pending.requestId, expiresAt: pending.expiresAt, scopeDigest: broker.pendingScopeDigest(pending.request)});
      return;
    }
    if (decision === "verify_ssh_approval") {
      if (
        typeof requestId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId) ||
        typeof subjectId !== "string" || typeof projectId !== "string" || typeof targetPath !== "string" ||
        !command || typeof command !== "object" || typeof command.executable !== "string" || !Array.isArray(command.args)
      ) {
        res.status(400).json({status: "invalid_ssh_verify_request"}); return;
      }
      const pending = broker.getPending(requestId);
      const grant = pending?.grantId ? broker.getGrant(pending.grantId) : undefined;
      const now = Date.now();
      const cmdArgs = command.args.map((a: unknown) => String(a));
      const commandMatches = Boolean(
        pending?.request.command &&
        pending.request.command.executable === command.executable &&
        JSON.stringify(pending.request.command.args ?? []) === JSON.stringify(cmdArgs)
      );
      if (
        !pending || pending.status !== "approved" || !grant || Boolean(grant.revokedAt) || grant.expiresAt <= now || grant.uses >= grant.maxUses ||
        pending.request.subjectId !== subjectId || pending.request.projectId !== projectId ||
        pending.request.path !== targetPath || !commandMatches
      ) {
        res.status(403).json({status: "not_approved", detail: pending?.status ?? "unknown"}); return;
      }
      grant.uses += 1;
      broker.persist();
      res.json({status: "verified", requestId, grantId: grant.grantId, remainingUses: Math.max(0, grant.maxUses - grant.uses)});
      return;
    }
    // Bridge authentication remains mandatory; distinguish only authenticated bridge errors.
    if (typeof chatId !== "string" || !settings.allowedChatIds.has(chatId)) {
      res.status(400).json({status: "unregistered_telegram_user"}); return;
    }
    if(decision==="pair_browser"){
      if(typeof requestId!=="string"||!/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(requestId)||typeof otp!=="string"){
        res.status(400).json({status:"invalid_request_format"});return;
      }
      // The same human TOTP verifier/replay ledger is used; rate limit the
      // operator across pairing IDs, not just the current public challenge.
      const status=confirmBrowserPairing(broker,requestId.toLowerCase(),()=>verifier.verify("browser-pair:"+chatId,otp));
      res.status(status==="confirmed"?200:status==="invalid_otp"?401:410).json({status});
      return;
    }
    if (decision==="history") {
      res.json({status:"history",requests:broker.telegramApprovalHistory(chatId,20)});
      return;
    }
    if (typeof chatId === "string" && settings.allowedChatIds.has(chatId) && decision === "list") {
      res.json({status:"pending",requests:broker.listPending().map(item => ({
        requestId:item.requestId, scopeDigest:broker.pendingScopeDigest(item.request), summary:describeApprovalRequest(item.request).summary,title:describeApprovalRequest(item.request).title,requesterLabel:describeApprovalRequest(item.request).requesterLabel,
        subjectId:item.request.subjectId,providerLabel:item.request.providerLabel,
        projectId:item.request.projectId, profileId:item.request.profileId, capability:item.request.capability,
        preferredApprovalChannel:broker.prefersWebPlanApproval(item.request)?"web-operator":classifyAuthorityTier(item.request)==="tier2_chat_plan"?"chat-plan-signal":"telegram-totp",
        authorityTier:classifyAuthorityTier(item.request),
        capabilities:item.request.taskScope?.capabilities ?? [item.request.capability],
        paths:item.request.taskScope?.paths ?? (item.request.path ? [item.request.path] : []),
        commandSpecs:item.request.taskScope?.commandSpecs ?? (item.request.command ? [item.request.command] : []),
        networkTargets:item.request.taskScope?.networkTargets ?? (item.request.networkTarget ? [item.request.networkTarget] : []),
        tasks:item.request.taskScope?.tasks ?? (item.request.task ? [item.request.task] : []),
        ttlMs:approvalTtlAndUses(item.request).ttlMs,
        maxUses:approvalTtlAndUses(item.request).maxUses,
        path:item.request.path, taskScope:item.request.taskScope, writeTargets:item.request.writeTargets,
        nativeBinding:item.request.nativeBinding,
        workflowId:item.request.workflowId, planId:item.request.planId,planSha256:item.request.planSha256,requestedAt:item.requestedAt,expiresAt:item.expiresAt,
      })),renewableRequests:broker.listRenewable().map(item=>({requestId:item.requestId,scopeDigest:broker.pendingScopeDigest(item.request),subjectId:item.request.subjectId,projectId:item.request.projectId,capability:item.request.capability,paths:item.request.taskScope?.paths??(item.request.path?[item.request.path]:[]),planId:item.request.planId,planSha256:item.request.planSha256,status:"expired",renewable:renewableScopeAllowed(item.request)}))}); return;
    }
    if(decision==="renew"){
      if(typeof chatId!=="string"||!settings.allowedChatIds.has(chatId)||typeof requestId!=="string"||typeof scopeDigest!=="string"){res.status(400).json({status:"invalid_request_format"});return;}
      try{
        const pending=broker.renewApproval(requestId,scopeDigest,renewableScopeAllowed);
        res.json({status:"pending",request:{requestId:pending.requestId,scopeDigest:broker.pendingScopeDigest(pending.request),...pending.request,paths:pending.request.taskScope?.paths??(pending.request.path?[pending.request.path]:[]),expiresAt:pending.expiresAt}});
      }catch(error){const status=error instanceof Error?error.message:"not_renewable";res.status(status==="scope_denied"?403:status==="renew_rate_limited"?429:409).json({status});}
      return;
    }
    if (decision === "approve_batch") {
      const items = (req.body as { items?: unknown })?.items;
      const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
      if (!Array.isArray(items) || items.length < 1 || items.length > 5 || typeof otp !== "string") {
        res.status(400).json({status: "invalid_request_format"}); return;
      }
      const normalized: Array<{ requestId: string; scopeDigest: string; pending: NonNullable<ReturnType<ApprovalBroker["getPending"]>> }> = [];
      const seen = new Set<string>();
      for (const entry of items) {
        if (!entry || typeof entry !== "object") {
          res.status(400).json({status: "invalid_request_format"}); return;
        }
        const rawId = (entry as { requestId?: unknown }).requestId;
        const rawDigest = (entry as { scopeDigest?: unknown }).scopeDigest;
        if (typeof rawId !== "string" || !uuidRe.test(rawId) || typeof rawDigest !== "string" || !rawDigest.trim()) {
          res.status(400).json({status: "invalid_request_format"}); return;
        }
        const normId = rawId.toLowerCase();
        if (seen.has(normId)) {
          res.status(400).json({status: "duplicate_request_id", requestId: normId}); return;
        }
        seen.add(normId);
        const itemPending = broker.getPending(normId);
        if (!itemPending || itemPending.status !== "pending") {
          res.status(410).json({status: "unavailable", requestId: normId}); return;
        }
        const currentDigest = broker.pendingScopeDigest(itemPending.request);
        if (rawDigest !== currentDigest) {
          res.status(409).json({status: "scope_changed", requestId: normId}); return;
        }
        const original = itemPending.request;
        if (![original.capability, ...(original.taskScope?.capabilities ?? [])].every(c => ALLOWED_CAPABILITIES.has(c))) {
          res.status(403).json({status: "not_supported_for_telegram", requestId: normId}); return;
        }
        if (original.workflowId && (!original.profileId || !original.planId || !/^[a-f0-9]{64}$/i.test(original.planSha256 ?? "") || (!original.path && !original.taskScope?.paths.length))) {
          res.status(400).json({status: "incomplete_task_scope", requestId: normId}); return;
        }
        if (!renewableScopeAllowed(original)) {
          res.status(403).json({status: "scope_denied", requestId: normId}); return;
        }
        normalized.push({ requestId: normId, scopeDigest: currentDigest, pending: itemPending });
      }
      if (!verifier.verifyBatch(normalized.map(x => x.requestId), otp)) {
        console.info(JSON.stringify({event:"telegram_approval",channel:"telegram-totp",decision:"approve_batch",count:normalized.length,outcome:"invalid_otp"}));
        res.status(401).json({status: "invalid_otp"}); return;
      }
      const results: Array<{ requestId: string; status: string; grantId?: string; expiresAt?: number }> = [];
      for (const { requestId: itemId, scopeDigest: itemDigest, pending: itemPending } of normalized) {
        const original = itemPending.request;
        const { ttlMs, maxUses } = approvalTtlAndUses(original);
        const itemAudit = (outcome: string) => console.info(JSON.stringify({
          event: "telegram_approval", channel: "telegram-totp", requestId: itemId,
          subjectDigest: createHash("sha256").update(original.subjectId).digest("hex"),
          projectId: original.projectId, scopeDigest: itemDigest, decision: "approve_batch", outcome,
        }));
        try {
          const grant = broker.approveFromTrustedChannel(itemId, {
            approvedBy: "telegram-totp-operator",
            approvalChannel: "telegram-totp",
            chatId,
            subjectId: original.subjectId,
            providerLabel: original.providerLabel,
            projectId: original.projectId,
            profileId: original.profileId,
            capabilities: original.taskScope?.capabilities ?? [original.capability],
            paths: original.taskScope?.paths ?? (original.path ? [original.path] : undefined),
            commands: original.taskScope?.commandSpecs?.map(c => c.executable) ?? (original.command ? [original.command.executable] : undefined),
            commandSpecs: original.taskScope?.commandSpecs ?? (original.command ? [original.command] : undefined),
            networkTargets: original.taskScope?.networkTargets ?? (original.networkTarget ? [original.networkTarget] : undefined),
            ttlMs,
            maxUses,
            task: original.task,
            workflowId: original.workflowId,
            planId: original.planId,
            planSha256: original.planSha256,
            writeTargets: original.writeTargets,
          });
          itemAudit("approved");
          results.push({ requestId: itemId, status: "approved", expiresAt: grant.expiresAt, grantId: grant.grantId });
        } catch {
          itemAudit("approval_failed");
          results.push({ requestId: itemId, status: "not_approved" });
        }
      }
      const approvedCount = results.filter(r => r.status === "approved").length;
      const batchStatus = approvedCount === results.length ? "approved" : approvedCount > 0 ? "partial" : "not_approved";
      res.status(approvedCount > 0 ? 200 : 409).json({status: batchStatus, results});
      return;
    }
    if (typeof chatId !== "string" || !settings.allowedChatIds.has(chatId) ||
        typeof requestId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId) ||
        !["approve","deny"].includes(decision) || typeof otp !== "string") {
      res.status(400).json({status: "invalid_request_format"}); return;
    }
    const pending = broker.getPending(requestId);
    if (!pending || pending.status !== "pending") {
      res.status(410).json({status: "unavailable"}); return;
    }
    const audit = (outcome:string) => console.info(JSON.stringify({event:"telegram_approval",channel:"telegram-totp",requestId,subjectDigest:createHash("sha256").update(pending.request.subjectId).digest("hex"),projectId:pending.request.projectId,scopeDigest:broker.pendingScopeDigest(pending.request),decision,outcome}));
    if ((pending.request.workflowId || scopeDigest !== undefined) && scopeDigest !== broker.pendingScopeDigest(pending.request)) {
      audit("scope_changed");
      res.status(409).json({status:"scope_changed"}); return;
    }
    if (![pending.request.capability, ...(pending.request.taskScope?.capabilities ?? [])].every(c => ALLOWED_CAPABILITIES.has(c))) {
      audit("unsupported_scope");
      res.status(403).json({status: "not_supported_for_telegram"}); return;
    }
    const original = pending.request;
    const { ttlMs, maxUses } = approvalTtlAndUses(original);
    if (original.workflowId && (!original.profileId || !original.planId || !/^[a-f0-9]{64}$/i.test(original.planSha256 ?? "") || (!original.path && !original.taskScope?.paths.length))) {
      res.status(400).json({status:"incomplete_task_scope"}); return;
    }
    if(!renewableScopeAllowed(original)){res.status(403).json({status:"scope_denied"});return;}
    if (!verifier.verify(requestId, otp)) {
      audit("invalid_otp");
      res.status(401).json({status: "invalid_otp"}); return;
    }
    if (decision === "deny") {
      broker.denyFromTrustedChannel(requestId);
      audit("denied");
      res.json({status: "denied", requestId}); return;
    }
    try {
      const grant = broker.approveFromTrustedChannel(requestId, {
        approvedBy: "telegram-totp-operator",
        approvalChannel: "telegram-totp",
        chatId,
        subjectId: original.subjectId,
        providerLabel: original.providerLabel,
        projectId: original.projectId,
        profileId: original.profileId,
        capabilities: original.taskScope?.capabilities ?? [original.capability],
        paths: original.taskScope?.paths ?? (original.path ? [original.path] : undefined),
        commands: original.taskScope?.commandSpecs?.map(c => c.executable) ?? (original.command ? [original.command.executable] : undefined),
        commandSpecs: original.taskScope?.commandSpecs ?? (original.command ? [original.command] : undefined),
        networkTargets: original.taskScope?.networkTargets ?? (original.networkTarget ? [original.networkTarget] : undefined),
        ttlMs,
        maxUses,
        task: original.task,
        workflowId: original.workflowId,
        planId: original.planId,
        planSha256: original.planSha256,
        writeTargets: original.writeTargets,
      });
      audit("approved");
      res.json({status: "approved", requestId, expiresAt: grant.expiresAt, grantId: grant.grantId});
    } catch {
      audit("approval_failed");
      res.status(409).json({status: "not_approved"});
    }
  });
}
