import path from "node:path";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { classifyAuthorityTier, validNativeExecutionBinding, type CapabilityRequest } from "./capability-policy.js";
import { actionDigest } from "./capability-ticket.js";
import { renewableScopeAllowed } from "./telegram-totp-approval.js";
import { browserPairCookie, browserPairTtlMs, startBrowserPairing, readBrowserPairing, claimBrowserPairing } from "./operator-browser-pairing.js";

import express from "express";

import type { ApprovalBroker } from "./approval-broker.js";
import { describeApprovalRequest } from "./approval-broker.js";
import { tokensEqual } from "../../src/auth.js";
import type { AppConfig } from "./config.js";
import type { EnrollmentRequestRecord, ExecutorRegistry } from "./executor-registry.js";
import { ordinaryEnrollmentWebEligible } from "./ordinary-enrollment-review.js";
import type { AgentCoreDeviceRegistration } from "./agentcore-broker.js";

function escapeHtml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function isValidUuid(id?: string): boolean {
  return typeof id === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id);
}

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>${escapeHtml(title)}</title>
  <style>
    :root { color-scheme: dark; font-family: ui-sans-serif, system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b1020; color: #e8ecf5; }
    main { width: min(620px, calc(100vw - 40px)); padding: 28px; border: 1px solid #2a3550; border-radius: 16px; background: #121a2d; }
    code { overflow-wrap: anywhere; color: #bad0ff; }
    .warning { padding: 12px; border-radius: 10px; background: #3c2316; color: #ffd8bd; }
    .ok { color: #9de8af; }
    .error { color: #ff9f9f; }
    label { display: block; margin: 14px 0 6px; font-weight: 650; }
    input, select { box-sizing: border-box; width: 100%; padding: 10px; border: 1px solid #52617d; border-radius: 9px; background: #0b1020; color: white; }
    .buttons { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 16px; }
    button { padding: 12px; border: 0; border-radius: 9px; color: white; font: inherit; font-weight: 700; cursor: pointer; }
    .approve { background: #2f7d46; } .deny { background: #9a3d3d; }
  </style>
</head>
<body><main><h1>${escapeHtml(title)}</h1>${body}</main></body>
</html>`;
}

function requestSummary(broker: ApprovalBroker, requestId: string): string | undefined {
  const pending = broker.getPending(requestId);
  if (!pending) {
    return undefined;
  }
  const req = pending.request;
  const display = describeApprovalRequest(req);
  return `
    <p><strong>요청자:</strong> ${escapeHtml(display.requesterLabel)}</p>
    <p><strong>제목:</strong> ${escapeHtml(display.title)}</p>
    <p><strong>요약:</strong> ${escapeHtml(display.summary)}</p>
    <p><strong>프로젝트:</strong> <code>${escapeHtml(req.projectId)}</code></p>
    <p><strong>Capability:</strong> <code>${escapeHtml(req.capability)}</code></p>
    <p><strong>OAuth client:</strong> <code>${escapeHtml(req.subjectId)}</code></p>
    ${req.providerLabel ? `<p><strong>표시 provider:</strong> <code>${escapeHtml(req.providerLabel)}</code></p>` : ""}
    ${req.path ? `<p><strong>경로:</strong> <code>${escapeHtml(req.path)}</code></p>` : ""}
    ${req.command ? `<p><strong>명령:</strong> <code>${escapeHtml(path.basename(req.command.executable))} ${escapeHtml((req.command.args ?? []).join(" "))}</code></p>` : ""}
    ${req.nativeBinding ? `<p><strong>장치:</strong> <code>${escapeHtml(req.nativeBinding.deviceId)}</code></p>
    <p><strong>프로젝트 정본:</strong> <code>${escapeHtml(req.nativeBinding.projectRoot)}</code></p>
    <p><strong>실행기:</strong> <code>${escapeHtml(req.nativeBinding.executable)}</code></p>
    <p><strong>실행기 SHA-256:</strong> <code>${escapeHtml(req.nativeBinding.executableSha256)}</code></p>
    <p><strong>worker 릴리스:</strong> <code>${escapeHtml(req.nativeBinding.workerReleaseId)}</code></p>
    <p><strong>릴리스 SHA-256:</strong> <code>${escapeHtml(req.nativeBinding.workerManifestDigest)}</code></p>
    <p><strong>정책 SHA-256:</strong> <code>${escapeHtml(req.nativeBinding.serverPolicyDigest)}</code></p>` : ""}
    ${req.networkTarget ? `<p><strong>네트워크:</strong> <code>${escapeHtml(req.networkTarget)}</code></p>` : ""}
    <p><strong>상태:</strong> ${escapeHtml(pending.status)}</p>
  `;
}

/** Only operator-configured, exact Plan scopes use the ordinary web path.
 * This is display/approval routing, not new execution authority. Protected
 * host writes, managed services, deployment and shell scopes retain OTP. */
export function webPlanApprovalEligible(config: AppConfig, req: CapabilityRequest): boolean {
  if(req.task==="workspace.approved-exec-v1"){
    const command=req.command;
    return Boolean(config.oauthApprovalKey&&config.executorUrl&&config.allowedPathRoot==="/work/sandbox"&&
      req.profileId==="coka-base"&&req.capability==="workspace.exec"&&
      req.path?.startsWith("/work/sandbox/")&&path.normalize(req.path)===req.path&&
      !req.taskScope&&!req.nativeBinding&&!req.workflowId&&!req.planId&&!req.planSha256&&
      !req.workflowRootScope&&!req.writeTargets?.length&&!req.networkTarget&&!req.resource&&
      command&&/^[A-Za-z0-9._+-]{1,64}$/.test(command.executable)&&
      !/^(?:docker(?:-compose)?|colima|launchctl|systemctl|service|muse-ops|sudo|su|doas|sh|bash|zsh|fish|dash|ksh|cmd|powershell|pwsh|busybox|wscript|cscript|osascript|schtasks|sc|reg|shutdown|reboot|diskutil|mount|umount|chmod|chown)(?:\.exe)?$/i.test(command.executable)&&
      Array.isArray(command.args)&&
      (config.webPlanApprovalScopes??[]).includes(req.projectId+":"+command.executable)&&
      classifyAuthorityTier(req)==="tier1_auto"&&renewableScopeAllowed(req));
  }
  const scope = req.taskScope;
  if (!config.oauthApprovalKey || !req.planId || !req.workflowId ||
      !/^[a-f0-9]{64}$/i.test(req.planSha256 ?? "") || req.workflowRootScope ||
      !scope || scope.capabilities.length !== 1 || scope.capabilities[0] !== req.capability ||
      !["workspace.exec", "host.exec"].includes(req.capability) ||
      scope.paths.length !== 1 || scope.paths[0] !== req.path ||
      scope.tasks?.length !== 1 || scope.tasks[0] !== "project.exec" || req.task !== "project.exec" ||
      req.networkTarget || scope.networkTargets?.length || req.writeTargets?.length ||
      !scope.commandSpecs?.length || scope.commandSpecs.length > 20 || !req.command) return false;
  const executable = req.command.executable;
  if (!(config.webPlanApprovalScopes ?? []).includes(req.projectId + ":" + executable) ||
      /^(?:docker(?:-compose)?|colima|launchctl|systemctl|service|muse-ops|sudo|su|doas|sh|bash|zsh|fish|dash|ksh|cmd|powershell|pwsh|busybox|wscript|cscript|osascript|schtasks|sc|reg|shutdown|reboot|diskutil|mount|umount|chmod|chown)(?:\.exe)?$/i.test(executable) ||
      !/^[A-Za-z0-9._+-]{1,64}$/.test(executable) ||
      scope.commandSpecs.some(c => c.executable !== executable || !Array.isArray(c.args)) ||
      new Set(scope.commandSpecs.map(c => JSON.stringify(c.args))).size !== scope.commandSpecs.length ||
      JSON.stringify(req.command.args ?? []) !== JSON.stringify(scope.commandSpecs[0]!.args)) return false;
  if (req.capability === "host.exec") {
    if (!validNativeExecutionBinding(req.nativeBinding) || req.nativeBinding.executable !== executable ||
        req.nativeBinding.projectRoot !== req.path) return false;
  } else if (req.nativeBinding) return false;
  return renewableScopeAllowed(req);
}

export function registerApprovalRoutes(
  app: express.Express,
  config: AppConfig,
  broker: ApprovalBroker,
  executorRegistry?: ExecutorRegistry,
  enrollmentContext?: () => { devices: AgentCoreDeviceRegistration[]; managedRoots: string[] },
): void {
  const form = express.urlencoded({ extended: false, limit: "16kb" });
  const eligible = (req: CapabilityRequest) => webPlanApprovalEligible(config, req);
  broker.setWebPlanApprovalEligibility(eligible);
  // A browser session is a human authentication receipt, not a capability grant.
  // Never expose the session value through a tool, URL, log or approval response body.
  const sessionCookie = "__Host-coka-plan-session";
  const sessionTTL = 7 * 24 * 60 * 60_000;
  const sessions = new Map<string, { expiresAt: number; keyDigest: string; logoutNonce: string }>();
  const reviewChallenges = new Map<string, { requestId: string; scopeDigest: string; actionDigest?: string; sessionId: string; expiresAt: number }>();
  const digestText = (value:string) => createHash("sha256").update(value).digest("hex");
  const sessionOptions = {httpOnly:true,secure:true,sameSite:"lax" as const,path:"/"};
  function pruneSessions(now:number) {
    for(const [id,value] of sessions) if(value.expiresAt<=now || !config.oauthApprovalKey || value.keyDigest!==digestText(config.oauthApprovalKey)) sessions.delete(id);
    for(const [id,value] of reviewChallenges) if(value.expiresAt<=now || !sessions.has(value.sessionId)) reviewChallenges.delete(id);
  }
  function readCookie(request:express.Request,name:string):string|undefined {
    const cookies=(request.headers.cookie??"").split(";").map(x=>x.trim()).filter(x=>x.startsWith(name+"="));
    if(cookies.length!==1)return undefined;
    const raw=cookies[0]!.slice(name.length+1);
    return /^[a-f0-9]{64}$/.test(raw)?raw:undefined;
  }
  function browserSession(request:express.Request):string|undefined {
    pruneSessions(Date.now());
    const raw=readCookie(request,sessionCookie);
    if(!raw)return undefined;
    const id=digestText(raw);
    return sessions.has(id)?id:undefined;
  }
  function createSession(response:express.Response):string|undefined {
    const now=Date.now();
    pruneSessions(now);
    if(sessions.size>=32||!config.oauthApprovalKey)return undefined;
    const raw=randomBytes(32).toString("hex");
    const id=digestText(raw);
    sessions.set(id,{expiresAt:now+sessionTTL,keyDigest:digestText(config.oauthApprovalKey),logoutNonce:randomUUID()});
    response.cookie(sessionCookie,raw,{...sessionOptions,maxAge:sessionTTL});
    return id;
  }
  function sameOriginPost(request:express.Request):boolean {
    if(request.get("sec-fetch-site")==="cross-site")return false;
    const origin=request.get("origin");
    if(!origin)return true; // Non-browser clients still require cookie and exact one-time challenge.
    try{
      const expected=config.publicUrl?new URL(config.publicUrl).origin:request.protocol+"://"+request.get("host");
      return origin===expected;
    }catch{return false;}
  }
  // HTML navigation POST (unlike fetch in CORS mode) can serialize Origin as
  // null under no-referrer. Keep same-origin form submissions functional,
  // while withholding referrers from other origins and retaining the exact
  // Origin check, session and one-time challenge checks below.
  const protect = (response: express.Response) => response.set({
    "Cache-Control":"no-store", "Referrer-Policy":"same-origin", "X-Content-Type-Options":"nosniff",
    "Content-Security-Policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  });
  const formError = (response: express.Response, status: number, message: string) =>
    protect(response).status(status).type("html").send(page("Plan 승인", "<p class=\"error\">"+escapeHtml(message)+"</p>"));

  function renderBrowserPairing(requestId:string,response:express.Response,pair?:ReturnType<typeof readBrowserPairing>){
    const enrollment=executorRegistry?.getEnrollmentRequest(requestId);
    const req=broker.getPending(requestId)?.request;
    const display=req?describeApprovalRequest(req):{requesterLabel:"Coka",title:"실행기 등록 검토",summary:"등록만 승인하며, 별도의 실제 실행 및 릴리스 승인 조건은 유지합니다."};
    response.type("html").send(page("공용 Plan 승인",`
      <p><strong>요청자:</strong> ${escapeHtml(display.requesterLabel)}</p>
      <p><strong>작업 제목:</strong> ${escapeHtml(display.title)}</p>
      <p><strong>프로젝트:</strong> ${escapeHtml(req?.projectId ?? enrollment?.spec.projectScopes[0]?.projectId ?? "-")}</p>
      <p>${escapeHtml(display.summary)}</p>
      <p>웹에서는 인증키나 OTP를 입력하지 않습니다. 등록된 개인 Telegram 승인 경로로 브라우저를 한 번 연결하면 이후 승인·거부만 선택합니다.</p>
      ${!broker.otpEnabled?'<p class="warning">등록된 운영자 연결 경로가 준비되지 않았습니다. 기존 운영자 승인 경로를 확인하세요.</p>':pair?`
        <p>본인이 직접 시작한 브라우저 연결만 확인하세요. 연결은 작업 자체를 승인하지 않습니다.</p>
        <p>등록된 vicHermBot 개인 채팅에서 아래 명령 끝에 Google OTP 6자리를 붙여 한 번 전송하세요. 다른 사람이 보낸 연결 번호는 사용하지 마세요.</p>
        <p><code>/coka browser ${escapeHtml(pair.id)}</code></p>
        <p><a href="https://t.me/vichermbot" rel="noopener noreferrer">기존 Telegram 승인 채팅 열기</a></p>
        <form method="post"><input type="hidden" name="mode" value="plan-review"><button type="submit">${pair.confirmed?"승인 화면 열기":"브라우저 연결 확인"}</button></form>
      `:`<form method="post"><input type="hidden" name="mode" value="plan-pair-start"><button type="submit">최초 브라우저 연결</button></form>`}
    `));
  }

  // This route can revoke the session even after the last Plan has been decided.
  // Visiting a link never grants or revokes anything.
  app.get("/approvals/session", (request,response)=>{
    protect(response);
    const id=browserSession(request);
    const session=id?sessions.get(id):undefined;
    if(!session){response.type("html").send(page("운영자 세션","<p>현재 인증된 운영자 세션이 없습니다. 다음 Plan 링크에서 최초 인증하세요.</p>"));return;}
    response.type("html").send(page("운영자 세션",`<p>현재 브라우저 인증 만료: ${new Date(session.expiresAt).toISOString()}</p>
      <p>세션 종료는 이미 발급된 개별 작업 승인을 자동 철회하지 않습니다.</p>
      <form method="post"><input type="hidden" name="logout_nonce" value="${escapeHtml(session.logoutNonce)}"><button type="submit">운영자 세션 종료</button></form>`));
  });
  app.post("/approvals/session",form,(request,response)=>{
    protect(response);
    if(!sameOriginPost(request)){formError(response,403,"다른 사이트의 세션 종료를 거절했습니다.");return;}
    const id=browserSession(request);
    const session=id?sessions.get(id):undefined;
    if(!id||!session||request.body?.logout_nonce!==session.logoutNonce){formError(response,403,"유효한 운영자 세션이 없습니다.");return;}
    sessions.delete(id);pruneSessions(Date.now());response.clearCookie(sessionCookie,sessionOptions);
    response.type("html").send(page("운영자 세션 종료","<p>운영자 인증 세션을 종료했습니다. 다음 승인 시 최초 인증을 다시 수행하세요.</p>"));
  });

  function renderPlanReview(requestId:string, response:express.Response, sessionId:string) {
    const pending = broker.getPending(requestId);
    const details = broker.getStatusDetails(requestId);
    const session=sessions.get(sessionId);
    if(!pending||details?.status!=="pending"||!eligible(pending.request)||!session||session.expiresAt<=Date.now()){
      formError(response,403,"유효한 운영자 세션 또는 승인 요청이 없습니다.");return;
    }
    const req=pending.request;
    const digest=broker.pendingScopeDigest(req);
    const now=Date.now();
    pruneSessions(now);
    // Keep at most one live challenge for each session/request; no other
    // browser can invalidate a legitimate operator's review merely by visiting.
    for(const [id,value] of reviewChallenges) if(value.requestId===requestId&&value.sessionId===sessionId)reviewChallenges.delete(id);
    if(reviewChallenges.size>=128){formError(response,503,"승인 검토가 많습니다. 잠시 후 다시 열어 주세요.");return;}
    const challenge=randomUUID();
    reviewChallenges.set(challenge,{requestId,scopeDigest:digest,actionDigest:actionDigest(req),sessionId,expiresAt:Math.min(now+120000,pending.expiresAt,session.expiresAt)});
    const specs=req.taskScope?.commandSpecs??[req.command!];
    const argv=specs.map(spec=>`<li><code>${escapeHtml(JSON.stringify([spec.executable,...(spec.args??[])]))}</code></li>`).join("");
    const display=describeApprovalRequest(req);
    response.type("html").send(page("공용 Plan 승인",`
      <p class="ok">등록된 브라우저 · 승인 또는 거부만 선택하세요</p>
      <p><strong>요청자:</strong> ${escapeHtml(display.requesterLabel)}</p>
      <p><strong>작업 제목:</strong> ${escapeHtml(display.title)}</p>
      <p>${escapeHtml(display.summary)}</p>
      <p><strong>프로젝트:</strong> ${escapeHtml(req.projectId)}</p>
      <p><strong>허용 경로:</strong> <code>${escapeHtml(req.taskScope?.paths[0]??req.path!)}</code></p>
      <p><strong>허용 명령:</strong></p><ol>${argv}</ol>
      <p class="warning">명시된 명령만, 최대 ${specs.length}회, 30분 동안 승인합니다. 다른 명령, 장치 또는 변경된 Plan에는 적용되지 않습니다.</p>
      <form method="post" autocomplete="off">
        <input type="hidden" name="mode" value="plan-decision">
        <input type="hidden" name="review_challenge" value="${escapeHtml(challenge)}">
        <div class="buttons"><button class="approve" name="decision" value="approve" type="submit">승인</button><button class="deny" name="decision" value="deny" type="submit">거부</button></div>
      </form>
      <details><summary>정확한 승인 범위 및 검증 정보</summary>
        ${requestSummary(broker,requestId)}
        ${req.planId?`<p><strong>Plan:</strong> ${escapeHtml(req.planId)} · <code>${escapeHtml(req.planSha256??"")}</code></p>`:"<p>일반 단일 실행 · 별도 개인키 서명 없음</p>"}
        <p><strong>정확한 scope SHA-256:</strong> <code>${escapeHtml(digest)}</code></p>
      </details>
      <form method="post" autocomplete="off">
        <input type="hidden" name="mode" value="plan-logout">
        <input type="hidden" name="review_challenge" value="${escapeHtml(challenge)}">
        <button type="submit">운영자 세션 종료</button>
      </form>`));
  }

  // Registration uses the existing, independently OTP-paired operator
  // session and request-bound review challenge. No capability grant is issued.
  // Ordinary exact managed project enrollments reuse the verified operator
  // session; no requester, anonymous browser or protected role is granted authority.
  function releaseEnrollmentEligible(record:EnrollmentRequestRecord):boolean {
    const s=record.spec, p=s.projectScopes[0];
    const exact=(a:readonly string[], b:readonly string[])=>a.length===b.length&&[...a].sort().join("\\0")===[...b].sort().join("\\0");
    return record.state==="OPERATOR_REVIEW_REQUIRED" &&
      !executorRegistry?.getExecutor(s.executorId) &&
      s.executorId==="exec-mac-cdh-release" && s.deviceId==="vicMac.local" &&
      s.platform==="macos" && s.backend==="agentcore.antigravity" && s.mode==="cpaa" &&
      s.role==="owner-bound-release-only-executor" && s.purpose==="COKA_DEPLOYMENT" &&
      s.perReleaseHumanApprovalRequired===true && s.expiresAt==null &&
      !s.excludedAuthority &&
      exact(s.capabilities,["host.read","host.exec"]) &&
      exact(s.supportedWorkTypes,["build_test_debug","docker_container_deploy"]) &&
      s.projectScopes.length===1 && p?.projectId==="connector" &&
      p.root==="/Users/vicmac/DevMac/connector" && p.kind==="git" &&
      p.autoAllowWithinRegisteredScope===false && p.requiresPlanOrOtpForMutation===true &&
      !p.allowedExecutables && exact(p.allowedTasks,["project.read","agentcore.canary","coka.build","coka.deploy","coka.release"]);
  }
  function enrollmentEligible(record: EnrollmentRequestRecord): boolean {
    if (releaseEnrollmentEligible(record)) return true;
    if (!executorRegistry || !enrollmentContext) return false;
    try {
      const context = enrollmentContext();
      return ordinaryEnrollmentWebEligible(record,executorRegistry,context.devices,context.managedRoots);
    } catch { return false; }
  }
  function renderEnrollmentReview(record:EnrollmentRequestRecord,response:express.Response,sessionId:string) {
    const session=sessions.get(sessionId), now=Date.now();
    if(!session||session.expiresAt<=now||!enrollmentEligible(record)){
      formError(response,403,"유효한 운영자 등록 검토가 없습니다.");return;
    }
    pruneSessions(now);
    for(const [id,value] of reviewChallenges)if(value.requestId===record.requestId&&value.sessionId===sessionId)reviewChallenges.delete(id);
    if(reviewChallenges.size>=128){formError(response,503,"승인 검토가 많습니다.");return;}
    const challenge=randomUUID();
    reviewChallenges.set(challenge,{requestId:record.requestId,scopeDigest:record.requestSha256,sessionId,expiresAt:Math.min(now+120000,session.expiresAt)});
    response.type("html").send(page("실행기 등록 승인",`
      <p class="ok">등록된 브라우저 · 승인 또는 거부만 선택하세요</p>
      <p><strong>실행기:</strong> ${escapeHtml(record.spec.executorId)}</p>
      <p><strong>프로젝트:</strong> ${escapeHtml(record.spec.projectScopes.map(p=>p.projectId+" · "+p.root).join("; "))}</p>
      <p><strong>RFM:</strong> ${escapeHtml(record.rfm??"-")}</p>
      <p class="warning">${releaseEnrollmentEligible(record)?"Coka 배포 전용 실행기 등록만 승인합니다. 실제 배포는 배치별 별도 승인이 필요합니다.":"표시된 일반 프로젝트 등록만 승인합니다. 기존 실행 정책, 보호 승인 및 경로 검사는 유지됩니다. 등록 자체는 배포하지 않습니다."}</p>
      <details><summary>정확한 등록 범위 및 검증 정보</summary><pre style="white-space:pre-wrap;overflow-wrap:anywhere">${escapeHtml(JSON.stringify(record.spec,null,2))}</pre>
        <p>요청 SHA-256: <code>${escapeHtml(record.requestSha256)}</code></p>
        <p>역할 SHA-256: <code>${escapeHtml(record.roleSha256)}</code></p></details>
      <form method="post" autocomplete="off"><input type="hidden" name="mode" value="enrollment-decision">
      <input type="hidden" name="review_challenge" value="${escapeHtml(challenge)}">
      <div class="buttons"><button class="approve" name="decision" value="approve" type="submit">승인</button><button class="deny" name="decision" value="deny" type="submit">거부</button></div></form>`));
  }
  function enrollmentGet(request:express.Request,response:express.Response,record:EnrollmentRequestRecord){
    if(record.state!=="OPERATOR_REVIEW_REQUIRED"){
      response.type("html").send(page("실행기 등록 결과",record.state==="APPROVED"?'<p class="ok">등록 승인 완료. 별도의 보호된 실행이나 배포는 승인하지 않았습니다.</p>':'<p class="error">등록 요청 거부 완료.</p>'));return;
    }
    if(!enrollmentEligible(record)){formError(response,409,"등록 요청이 만료되었거나 현재 검토 범위와 일치하지 않습니다.");return;}
    const session=browserSession(request);
    if(session){renderEnrollmentReview(record,response,session);return;}
    renderBrowserPairing(record.requestId,response,readBrowserPairing(broker,readCookie(request,browserPairCookie)));
  }
  function enrollmentPost(request:express.Request,response:express.Response,record:EnrollmentRequestRecord){
    if(!sameOriginPost(request)){formError(response,403,"다른 사이트에서의 승인 요청을 거절했습니다.");return;}
    if(!enrollmentEligible(record)){formError(response,409,"이미 처리되었거나 만료된 등록 요청입니다.");return;}
    const now=Date.now(), mode=request.body?.mode;
    let session=browserSession(request);
    if(mode==="plan-pair-start"){
      if(session){renderEnrollmentReview(record,response,session);return;}
      if(!broker.otpEnabled){formError(response,403,"등록된 운영자 연결 경로가 없습니다.");return;}
      const existing=readBrowserPairing(broker,readCookie(request,browserPairCookie),now);
      if(existing){renderBrowserPairing(record.requestId,response,existing);return;}
      const created=startBrowserPairing(broker,now);
      if(!created){formError(response,429,"브라우저 연결 요청이 많습니다.");return;}
      response.cookie(browserPairCookie,created.raw,{...sessionOptions,maxAge:browserPairTtlMs});
      renderBrowserPairing(record.requestId,response,created);return;
    }
    if(mode==="plan-review"){
      if(!session){
        if(!broker.otpEnabled||!claimBrowserPairing(broker,readCookie(request,browserPairCookie),now)){
          formError(response,403,"등록된 운영자 연결이 필요합니다.");return;
        }
        session=createSession(response);
        if(!session){formError(response,503,"운영자 세션 한도입니다.");return;}
        response.clearCookie(browserPairCookie,sessionOptions);
      }
      renderEnrollmentReview(record,response,session);return;
    }
    const challenge=typeof request.body?.review_challenge==="string"?request.body.review_challenge:"";
    const review=reviewChallenges.get(challenge), decision=request.body?.decision;
    if(mode!=="enrollment-decision"||!session||!review||review.sessionId!==session||
       review.requestId!==record.requestId||review.scopeDigest!==record.requestSha256||review.expiresAt<=now){
      formError(response,403,"유효한 요청별 운영자 검토가 없습니다.");return;
    }
    if(decision!=="approve"&&decision!=="deny"){formError(response,400,"승인 또는 거부를 선택하세요.");return;}
    reviewChallenges.delete(challenge);
    try{
      if(decision==="approve")executorRegistry!.approveRequestByOperator(record.requestId,"operator-otp-paired-ui",now);
      else executorRegistry!.rejectRequestByOperator(record.requestId,now);
      response.type("html").send(page("실행기 등록 결과",decision==="approve"?'<p class="ok">등록 승인 완료. 별도의 보호된 실행이나 배포는 승인하지 않았습니다.</p>':'<p class="error">등록 요청 거부 완료.</p>'));
    }catch{formError(response,409,"등록 처리 실패. 서버 등록 상태를 먼저 확인하세요.");}
  }

  app.get("/approvals/:requestId", (request, response) => {
    protect(response);
    const requestId = request.params.requestId;
    const enrollment=executorRegistry?.getEnrollmentRequest(requestId);
    if(enrollment&&!broker.getPending(requestId)){enrollmentGet(request,response,enrollment);return;}
    const details = broker.getStatusDetails(requestId);
    if (!details) {
      const queryServerInstanceId =
        typeof request.query.serverInstanceId === "string" ? request.query.serverInstanceId : undefined;
      const instanceDiffers =
        isValidUuid(queryServerInstanceId) && queryServerInstanceId !== broker.serverInstanceId;
      const errorMsg = instanceDiffers
        ? `<p class="error">요청을 찾을 수 없습니다. (제공된 서버 인스턴스 ID(${escapeHtml(queryServerInstanceId!)})가 현재 서버 인스턴스와 다릅니다. 서버가 재시작되었을 수 있습니다)</p><p>먼저 실행 상태를 확인하세요.</p>`
        : `<p class="error">요청을 찾을 수 없습니다.</p><p>먼저 실행 상태를 확인하세요.</p>`;
      response.status(404).type("html").send(page("승인 요청 없음", errorMsg));
      return;
    }

    const reviewPending = broker.getPending(requestId)!;
    if (details.status === "pending" && eligible(reviewPending.request)) {
      const sessionId=browserSession(request);
      if(sessionId){renderPlanReview(requestId,response,sessionId);return;}
      renderBrowserPairing(requestId,response,readBrowserPairing(broker,readCookie(request,browserPairCookie)));
      return;
    }
    const summary = requestSummary(broker, requestId)!;

    if (details.status === "expired") {
      response.status(410).type("html").send(page(
        "승인 요청 만료",
        `${summary}<p class="error">${escapeHtml(details.guidance)}</p>`,
      ));
      return;
    }

    if (details.status === "approved") {
      if (details.grantStatus !== "active") {
        response.type("html").send(page(
          "coka capability 승인 이력",
          `${summary}
          <div class="warning">
            <p><strong>승인 이력:</strong> 승인 완료 (${escapeHtml(details.status)})</p>
            <p><strong>현재 권한 상태:</strong> <code>${escapeHtml(details.grantStatus)}</code></p>
            <p>${escapeHtml(details.guidance)}</p>
          </div>`,
        ));
        return;
      }
      response.type("html").send(page("coka capability 승인", `${summary}<p class="ok">승인 이력: 승인 완료. 현재 권한 상태: active.</p><p>${escapeHtml(details.guidance)}</p>`));
      return;
    }

    if (details.status !== "pending") {
      response.type("html").send(page("coka capability 승인", `${summary}<p>${escapeHtml(details.guidance)}</p>`));
      return;
    }
    const pending = broker.getPending(requestId)!;
    if (pending.request.taskScope && (!broker.otpEnabled || request.query.emergency === "1")) {
      response.type("html").send(page("공용 Plan 승인 경로", `${summary}<p>이 요청은 현재 웹 Plan 승인 대상으로 등록되지 않았습니다. 기존 공용 Plan 승인 또는 OTP 경로에서 정확한 전체 범위를 검토하세요.</p>`));
      return;
    }
    if (broker.otpEnabled && request.query.emergency !== "1") {
      response.set({"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}).type("html").send(page("OTP 승인", `${summary}<p>기존 vicHermBot의 승인 목록에서 이 요청의 범위를 확인하고 OTP로 답장하세요.</p><p>웹에는 인증키 입력란이 없습니다.</p>`));
      return;
    }
    response
      .set({
        "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
      })
      .type("html")
      .send(page("coka capability 승인", `
        ${summary}
        <p class="warning">이 승인은 표시된 capability에만 적용됩니다. HARD_DENY 항목은 승인할 수 없습니다.</p>
        ${pending.request.command ? '<p class="warning">실행 승인은 표시된 정확한 argv의 프로세스 시작을 허용합니다. 승인된 자식 프로세스 자체를 커널 수준으로 샌드박스하는 승인은 아니므로, 격리된 실행 환경 안에서만 승인하세요.</p>' : ""}
        <p>이 작업은 웹 간편 승인 대상이 아닙니다. 기존 등록된 OTP 또는 운영자 복구 절차를 사용하세요. 웹에는 인증키 입력란이 없습니다.</p>
      `));
  });

  app.post("/approvals/:requestId", form, (request, response) => {
    protect(response);
    if (!config.oauthApprovalKey) {
      response.status(503).type("html").send(page("승인 비활성", "<p class=\"error\">운영자 승인키가 구성되지 않았습니다.</p>"));
      return;
    }

    const requestId = request.params.requestId;
    const enrollment=executorRegistry?.getEnrollmentRequest(requestId);
    if(enrollment&&!broker.getPending(requestId)){enrollmentPost(request,response,enrollment);return;}
    const details = broker.getStatusDetails(requestId);
    if (!details) {
      const queryServerInstanceId =
        typeof request.query.serverInstanceId === "string" ? request.query.serverInstanceId : undefined;
      const instanceDiffers =
        isValidUuid(queryServerInstanceId) && queryServerInstanceId !== broker.serverInstanceId;
      const errorMsg = instanceDiffers
        ? `<p class="error">요청을 찾을 수 없습니다. (제공된 서버 인스턴스 ID(${escapeHtml(queryServerInstanceId!)})가 현재 서버 인스턴스와 다릅니다. 서버가 재시작되었을 수 있습니다)</p><p>먼저 실행 상태를 확인하세요.</p>`
        : `<p class="error">요청을 찾을 수 없습니다.</p><p>먼저 실행 상태를 확인하세요.</p>`;
      response.status(404).type("html").send(page("승인 요청 없음", errorMsg));
      return;
    }

    const pendingPlan = broker.getPending(requestId)!;
    const planMode = request.body?.mode;
    if (planMode === "plan-pair-start" || planMode === "plan-review" || planMode === "plan-decision" || planMode === "plan-logout") {
      if(!sameOriginPost(request)){formError(response,403,"다른 사이트에서의 승인 요청을 거절했습니다.");return;}
      const req = pendingPlan.request;
      if (details.status !== "pending") { formError(response, 409, "이미 처리되었거나 만료된 요청입니다."); return; }
      if (!eligible(req)) { formError(response, 403, "현재 Plan은 웹 승인 대상이 아닙니다. 기존 OTP 경로를 확인하세요."); return; }
      const digest = broker.pendingScopeDigest(req);
      const now = Date.now();
      pruneSessions(now);
      let sessionId=browserSession(request);
      if (planMode === "plan-pair-start") {
        if(sessionId){renderPlanReview(requestId,response,sessionId);return;}
        if(!broker.otpEnabled){formError(response,403,"등록된 운영자 연결 경로가 없습니다.");return;}
        const existing=readBrowserPairing(broker,readCookie(request,browserPairCookie),now);
        if(existing){renderBrowserPairing(requestId,response,existing);return;}
        const created=startBrowserPairing(broker,now);
        if(!created){formError(response,429,"브라우저 연결 요청이 많습니다. 기존 요청 만료 후 다시 시도하세요.");return;}
        response.cookie(browserPairCookie,created.raw,{...sessionOptions,maxAge:browserPairTtlMs});
        renderBrowserPairing(requestId,response,created);
        return;
      }
      if (planMode === "plan-review") {
        if(!sessionId){
          if(!broker.otpEnabled||!claimBrowserPairing(broker,readCookie(request,browserPairCookie),now)){
            formError(response,403,"이 브라우저의 등록된 운영자 연결을 먼저 완료하세요.");return;
          }
          sessionId=createSession(response);
          if(!sessionId){formError(response,503,"운영자 세션 한도입니다. 기존 세션을 종료한 후 다시 연결하세요.");return;}
          response.clearCookie(browserPairCookie,sessionOptions);
        }
        renderPlanReview(requestId,response,sessionId);
        return;
      }
      const challenge = typeof request.body?.review_challenge === "string" ? request.body.review_challenge : "";
      const review = reviewChallenges.get(challenge);
      if (!sessionId || !review || review.sessionId!==sessionId || review.requestId !== requestId || review.scopeDigest !== digest || review.actionDigest!==actionDigest(req) || review.expiresAt <= now) {
        formError(response,403,"유효한 운영자 검토가 없습니다. 승인 링크에서 다시 검토하세요."); return;
      }
      if(planMode==="plan-logout"){
        sessions.delete(sessionId);pruneSessions(now);response.clearCookie(sessionCookie,sessionOptions);
        response.type("html").send(page("운영자 세션 종료","<p>운영자 인증 세션을 종료했습니다. 다음 승인 시 최초 인증을 다시 수행하세요.</p>"));return;
      }
      const decision = request.body?.decision;
      if (decision !== "approve" && decision !== "deny") { formError(response,400,"승인 또는 거부를 명시적으로 선택하세요."); return; }
      reviewChallenges.delete(challenge);
      if (decision === "deny") {
        broker.denyFromTrustedChannel(requestId);
        console.log(JSON.stringify({event:"capability_approval",channel:"local-ui",requestId,projectId:req.projectId,scopeDigest:digest,decision:"denied"}));
        response.type("html").send(page("요청 거부",'<p>공용 Plan 요청을 거부했습니다.</p><p><a href="/approvals/session">운영자 세션 관리</a></p>'));
        return;
      }
      const scope = req.taskScope??{capabilities:[req.capability],paths:[req.path!],commandSpecs:[req.command!]};
      try {
        const grant = broker.approveFromTrustedChannel(requestId,{
          approvedBy:"operator", approvalChannel:"local-ui", subjectId:req.subjectId, providerLabel:req.providerLabel,
          projectId:req.projectId, profileId:req.profileId, capabilities:scope.capabilities, paths:scope.paths,
          commands:scope.commandSpecs!.map(c=>c.executable), commandSpecs:scope.commandSpecs,
          task:req.task, workflowId:req.workflowId, planId:req.planId, planSha256:req.planSha256,
          ttlMs:30*60_000, maxUses:scope.commandSpecs!.length,
        });
        console.log(JSON.stringify({event:"capability_approval",channel:"local-ui",requestId,projectId:req.projectId,scopeDigest:digest,decision:"approved",grantId:grant.grantId}));
        response.type("html").send(page("승인 완료",'<p class="ok">검토한 공용 Plan 범위가 승인되었습니다.</p><p><a href="/approvals/session">운영자 세션 관리</a></p>'));
      } catch {
        formError(response,409,"승인 상태를 확인하세요. 요청을 자동 재전송하지 마세요.");
      }
      return;
    }
    // Never partially approve a task scope through the old single-action form.
    if (pendingPlan.request.taskScope || pendingPlan.request.task==="workspace.approved-exec-v1") { formError(response,403,"복수 명령은 공용 Plan 검토 또는 기존 OTP 승인으로만 처리됩니다."); return; }
    const accessKey = typeof request.body?.access_key === "string" ? request.body.access_key : "";
    if (!accessKey || !tokensEqual(accessKey, config.oauthApprovalKey)) {
      response.status(401).type("html").send(page("승인 실패", "<p class=\"error\">운영자 인증키가 올바르지 않습니다.</p>"));
      return;
    }

    if (details.status === "expired") {
      response.status(410).type("html").send(page("승인 만료", `<p class="error">${escapeHtml(details.guidance)}</p>`));
      return;
    }

    if (details.status !== "pending") {
      response.status(409).type("html").send(page("이미 처리됨", `<p class="error">${escapeHtml(details.guidance)}</p>`));
      return;
    }

    if (request.body?.decision !== "approve" && request.body?.decision !== "deny") {
      response.status(400).type("html").send(page("승인 입력 오류", "<p class=\"error\">명시적인 승인 또는 거부 선택이 필요합니다.</p>"));
      return;
    }

    const pending = broker.getPending(requestId)!;

    if (request.body.decision === "deny") {
      broker.denyFromTrustedChannel(requestId);
      console.log(JSON.stringify({
        event: "capability_approval",
        requestId,
        subjectId: pending.request.subjectId,
        projectId: pending.request.projectId,
        capability: pending.request.capability,
        decision: "denied",
        at: new Date().toISOString(),
      }));
      response.type("html").send(page("요청 거부", "<p>Capability 요청을 거부했습니다.</p>"));
      return;
    }

    const ttlMs = Number(request.body?.ttl);
    const maxUses = Number(request.body?.max_uses);
    const req = pending.request;
    const grant = broker.approveFromTrustedChannel(requestId, {
      approvedBy: "operator",
      approvalChannel: "local-ui",
      subjectId: req.subjectId,
      providerLabel: req.providerLabel,
      projectId: req.projectId,
      capabilities: [req.capability],
      paths: req.path ? [req.path] : undefined,
      commands: req.command ? [path.basename(req.command.executable)] : undefined,
      commandSpecs: req.command
        ? [{ executable: path.basename(req.command.executable), args: [...(req.command.args ?? [])] }]
        : undefined,
      networkTargets: req.networkTarget ? [req.networkTarget] : undefined,
      ttlMs: Number.isFinite(ttlMs) ? ttlMs : 30 * 60_000,
      maxUses: Number.isFinite(maxUses) ? maxUses : 10,
    });

    console.log(JSON.stringify({
      event: "capability_approval",
      requestId,
      grantId: grant.grantId,
      subjectId: grant.subjectId,
      projectId: grant.projectId,
      capability: req.capability,
      decision: "approved",
      expiresAt: grant.expiresAt,
      maxUses: grant.maxUses,
      at: new Date().toISOString(),
    }));

    response.type("html").send(page(
      "승인 완료",
      `<p class="ok">승인되었습니다.</p><p>Grant: <code>${escapeHtml(grant.grantId)}</code></p><p>만료: ${new Date(grant.expiresAt).toISOString()}</p><p>최대 사용: ${grant.maxUses}</p>`,
    ));
  });
}
