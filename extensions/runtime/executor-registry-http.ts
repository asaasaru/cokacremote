import { randomBytes } from "node:crypto";
import express, { type Express, type Request, type Response } from "express";

import { tokensEqual } from "../../src/auth.js";
import type { AppConfig } from "./config.js";
import type { ExecutorRegistry } from "./executor-registry.js";

const MAX_PAYLOAD_BYTES = 32 * 1024;
const EXECUTOR_ROUTES = ["/executors", "/approvals/executors"];

function escapeHtml(value: unknown): string {
  if (typeof value !== "string") return "";
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function validatePayloadSize(request: Request, response: Response): boolean {
  const lenHeader = request.header("content-length");
  if (lenHeader) {
    const length = Number.parseInt(lenHeader, 10);
    if (Number.isFinite(length) && length > MAX_PAYLOAD_BYTES) {
      response.status(413).type("text/plain").send("Payload Too Large: maximum 32KB allowed");
      return false;
    }
  }
  return true;
}

function validateOriginAndHost(request: Request, response: Response): boolean {
  const origin = request.header("origin");
  if (!origin) return true;
  try {
    const originUrl = new URL(origin);
    const hostHeader = request.header("host");
    if (!hostHeader || originUrl.host.toLowerCase() !== hostHeader.toLowerCase()) {
      response.status(403).type("text/plain").send("Forbidden: Origin does not match Host");
      return false;
    }
    return true;
  } catch {
    response.status(403).type("text/plain").send("Forbidden: Invalid Origin header");
    return false;
  }
}

function validRequestId(value: unknown): value is string {
  return typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);
}

function renderOperatorPage(errorMessage?: string, nonce = "", reviewRequestId?: string): string {
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>범용 실행기 등록 관리자</title>
  <style>
    :root { color-scheme: dark; font-family: ui-sans-serif, system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b1020; color: #e8ecf5; }
    main { width: min(560px, calc(100vw - 40px)); padding: 28px; border: 1px solid #2a3550; border-radius: 16px; background: #121a2d; box-shadow: 0 20px 70px #0008; }
    h1 { margin: 0 0 12px; font-size: 20px; }
    p { color: #b8c1d8; line-height: 1.55; }
    .error { color: #ff9f9f; font-weight: 650; }
    .ok { color: #92e6b1; font-weight: 650; }
    .warning { color: #ffe0a0; }
    code { overflow-wrap: anywhere; }
    a { color: #a9c8ff; }
    button:disabled { opacity: .55; cursor: wait; }
    #exec-status { min-height: 1.5em; }
    #pending-links { display: grid; gap: 8px; }
    label { display: block; margin: 14px 0 6px; font-weight: 650; font-size: 13px; }
    input, select, textarea { box-sizing: border-box; width: 100%; padding: 10px; border: 1px solid #52617d; border-radius: 8px; background: #0b1020; color: white; font: inherit; }
    button { width: 100%; margin-top: 18px; padding: 12px; border: 0; border-radius: 8px; background: #5b8cff; color: white; font: inherit; font-weight: 700; cursor: pointer; }
  </style>
</head>
<body>
  <main>
    <h1>${reviewRequestId ? "실행기 등록 승인" : "범용 실행기 등록 관리자 (Operator)"}</h1>
    <p>${reviewRequestId ? "등록 요청 ID가 고정되어 있습니다. 해당 요청의 범위를 확인한 운영자만 인증키를 입력하여 승인하세요." : "운영자 인증키로 실행기 등록·조회·기능확장·철회·재등록을 관리합니다."}</p>
    ${reviewRequestId ? `<p><strong>등록 요청 ID:</strong> <code>${escapeHtml(reviewRequestId)}</code></p>
      <p class="warning">실행기 등록만 승인합니다. 실제 빌드·배포의 별도 승인 조건은 변경하지 않습니다.</p>` : ""}
    ${errorMessage ? `<p class="error">${escapeHtml(errorMessage)}</p>` : ""}
    <form method="post" action="/approvals/executors" autocomplete="off">
      <label for="access_key">운영자 인증키</label>
      <input id="access_key" name="access_key" type="password" required autofocus autocomplete="current-password" autocapitalize="none" spellcheck="false">
      ${reviewRequestId ? `<input id="action" name="action" type="hidden" value="approve_request">
      <input id="request_id" name="request_id" type="hidden" value="${escapeHtml(reviewRequestId)}">` : `
      <label for="action">작업 선택</label>
      <select id="action" name="action" required>
        <option value="" selected disabled>작업을 선택하세요</option>
        <option value="list">실행기 목록 조회 (list)</option>
        <option value="inspect">단일 실행기 조회 (inspect)</option>
        <option value="bootstrap_defaults">기본 실행기 일괄 등록 (bootstrap_defaults)</option>
        <option value="register">실행기 등록/재등록 (register)</option>
        <option value="update_capabilities">기능 확장/갱신 (update_capabilities)</option>
        <option value="add_project_scope">프로젝트 범위 추가 (add_project_scope)</option>
        <option value="approve_request">검토 요청 승인 (approve_request)</option>
        <option value="revoke">실행기 철회 (revoke)</option>
      </select>
      <label for="executor_id">실행기 ID (executor_id)</label>
      <input id="executor_id" name="executor_id" type="text" placeholder="exec-mac-native">
      <label for="request_id">등록 검토 요청 ID (approve_request용)</label>
      <input id="request_id" name="request_id" type="text" placeholder="UUID">
      <label for="reason">사유 (revoke용)</label>
      <input id="reason" name="reason" type="text" placeholder="operator_revoked">
      <label for="payload_json">상세 JSON (register/update_capabilities/add_project_scope용)</label>
      <textarea id="payload_json" name="payload_json" rows="5" placeholder='{"executorId":"exec-mac-native",...}'></textarea>
      `}
      <button type="submit">${reviewRequestId ? "이 등록 요청 승인" : "작업 실행"}</button>
    </form>
    <p id="exec-status" role="status" aria-live="polite"></p>
    <div id="pending-links"></div>
    <pre id="exec-result" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>
  </main>
  <script nonce="${nonce}">
    const form = document.querySelector('form');
    const result = document.getElementById('exec-result');
    const status = document.getElementById('exec-status');
    const pendingLinks = document.getElementById('pending-links');
    const keyInput = document.getElementById('access_key');
    const actionInput = document.getElementById('action');
    const requestInput = document.getElementById('request_id');
    const button = form.querySelector('button');
    const show = (message, kind = '') => {
      status.className = kind;
      status.textContent = message;
    };
    const updateButton = () => {
      const action = actionInput.value;
      button.textContent = action === 'approve_request' ? '이 등록 요청 승인' : action === 'list' ? '목록 조회 (승인 아님)' : '작업 실행';
      if (requestInput.type !== 'hidden') requestInput.required = action === 'approve_request';
    };
    actionInput.addEventListener('change', updateButton);
    updateButton();
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      if (button.disabled || !form.reportValidity()) return;
      const action = actionInput.value;
      const requestId = requestInput.value.trim();
      if (action === 'approve_request' && !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId)) {
        show('올바른 등록 요청 ID를 확인하세요. 승인 요청을 전송하지 않았습니다.', 'error');
        requestInput.focus();
        return;
      }
      requestInput.value = requestId;
      const body = new URLSearchParams(new FormData(form)).toString();
      button.disabled = true;
      actionInput.disabled = true;
      requestInput.disabled = true;
      keyInput.value = '';
      result.textContent = '';
      pendingLinks.replaceChildren();
      show('운영자 인증 및 작업 결과 확인 중…');
      try {
        const response = await fetch(form.getAttribute('action'), {
          method: 'POST', credentials: 'same-origin',
          headers: {'Accept':'application/json','Content-Type':'application/x-www-form-urlencoded'},
          body
        });
        let data;
        try { data = await response.json(); } catch { data = null; }
        if (!response.ok) {
          const hint = response.status === 401 ? '운영자 인증키가 일치하지 않습니다.' :
            response.status === 403 ? '접근 정책 또는 요청 출처 검증에서 거절되었습니다. 인증키 오류로 단정하지 마세요.' :
            response.status === 503 ? '운영자 승인 서비스가 준비되지 않았습니다.' :
            response.status === 409 ? '등록 요청 상태가 변경됐습니다. 기존 등록 상태를 확인하세요.' :
            response.status === 404 ? '등록 요청 또는 실행기를 찾을 수 없습니다.' :
            '입력값 및 요청 상태를 확인하세요.';
          show('처리 실패 (HTTP ' + response.status + '): ' + hint, 'error');
          if (data && typeof data.code === 'string') result.textContent = '오류 코드: ' + data.code;
          return;
        }
        if (!data || data.success !== true || data.action !== action) {
          show('응답 형식 또는 작업 종류가 일치하지 않습니다. 실제 등록 상태를 먼저 확인하세요.', 'error');
          return;
        }
        if (action === 'approve_request') {
          if (data.requestId !== requestId || data.approvalVerified !== true ||
              data.enrollmentState !== 'APPROVED' || data.executor?.effectiveStatus !== 'active') {
            show('서버 등록 검증 미완료. 승인 완료로 처리하지 않습니다.', 'error');
            return;
          }
          show((data.alreadyApproved ? '기존 등록 승인 확인 완료 (재등록 없음): ' : '등록 승인 완료: ') + data.executor.executorId, 'ok');
        } else if (action === 'list') {
          const pending = (Array.isArray(data.enrollmentRequests) ? data.enrollmentRequests : []).filter(r => r.state === 'OPERATOR_REVIEW_REQUIRED');
          show('목록 조회 완료 · 등록 승인 아님 · 등록 ' + (data.executors?.length ?? 0) + '개 / 대기 ' + pending.length + '건', 'warning');
          for (const entry of pending) {
            if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(entry.requestId)) continue;
            const link = document.createElement('a');
            link.href = '/approvals/executors?requestId=' + encodeURIComponent(entry.requestId);
            link.textContent = (entry.spec?.executorId || entry.requestId) + ' — 등록 승인 화면';
            pendingLinks.append(link);
          }
        } else {
          show('요청 처리 완료: ' + action, 'ok');
        }
        result.textContent = JSON.stringify(data, null, 2);
      } catch {
        show('통신 오류: 서버 등록 상태를 먼저 확인하세요. 결과가 불명확하므로 자동 재요청하지 않습니다.', 'error');
      } finally {
        keyInput.value = '';
        actionInput.disabled = false;
        requestInput.disabled = false;
        button.disabled = false;
      }
    });
  </script>
</body>
</html>`;
}

export function registerExecutorRegistryRoutes(
  app: Express,
  config: AppConfig,
  registry: ExecutorRegistry,
): void {
  app.use(EXECUTOR_ROUTES, (_request, response, next) => {
    const nonce = randomBytes(18).toString("base64");
    response.locals.executorNonce = nonce;
    response.set({
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`,
    });
    next();
  });

  app.get(EXECUTOR_ROUTES, (request, response) => {
    const reviewRequestId = request.query.requestId;
    if (reviewRequestId !== undefined && !validRequestId(reviewRequestId)) {
      response.status(400).type("html").send(renderOperatorPage("유효한 등록 요청 ID가 아닙니다. 작업을 전송하지 않았습니다.", response.locals.executorNonce));
      return;
    }
    // GET only renders a request-bound form; it does not authenticate, register or approve.
    response.type("html").send(renderOperatorPage(undefined, response.locals.executorNonce, reviewRequestId));
  });

  app.post(
    EXECUTOR_ROUTES,
    express.json({ limit: "32kb" }),
    express.urlencoded({ extended: false, limit: "32kb" }),
    (request, response) => {
      if (!validatePayloadSize(request, response)) return;
      if (!validateOriginAndHost(request, response)) return;

      const body = (request.body ?? {}) as Record<string, unknown>;
      const accessKey = typeof body.access_key === "string" ? body.access_key : request.header("x-operator-approval-key");
      const wantsJson = request.accepts(["html", "json"]) === "json" || request.is("application/json") !== false;

      const action = typeof body.action === "string" ? body.action.trim() : "";
      const requestIdForReview = body.request_id || body.requestId;
      const reviewRequestId = action === "approve_request" && validRequestId(requestIdForReview) ? requestIdForReview : undefined;
      if (!config.oauthApprovalKey || !accessKey || !tokensEqual(accessKey, config.oauthApprovalKey)) {
        const code = !config.oauthApprovalKey ? 503 : 401;
        if (wantsJson) {
          response.status(code).json({ error: code === 401 ? "Unauthorized" : "Operator approval unavailable", code: code === 401 ? "OPERATOR_AUTH_INVALID" : "OPERATOR_AUTH_UNCONFIGURED" });
          return;
        }
        response.status(code).type("html").send(renderOperatorPage(code === 401 ? "운영자 인증키가 올바르지 않습니다." : "운영자 승인 서비스가 준비되지 않았습니다.", response.locals.executorNonce, reviewRequestId));
        return;
      }
      const parsePayload = (): Record<string, unknown> => {
        if (body.payload && typeof body.payload === "object" && !Array.isArray(body.payload)) {
          return body.payload as Record<string, unknown>;
        }
        if (typeof body.payload_json === "string" && body.payload_json.trim()) {
          return JSON.parse(body.payload_json) as Record<string, unknown>;
        }
        return {};
      };

      try {
        // Optional optimistic precondition for authenticated operator clients.
        // Check and mutation run synchronously in this server instance; older
        // clients keep their existing contract until migrated.
        const hasPrecondition = Object.prototype.hasOwnProperty.call(body, "expectedRevision");
        if (hasPrecondition) {
          const expected = body.expectedRevision;
          if (expected !== null && (typeof expected !== "number" || !Number.isSafeInteger(expected) || expected < 1)) {
            response.status(400).json({error:"Invalid expected revision",code:"REGISTRY_REVISION_INVALID"});
            return;
          }
          let targetId: unknown;
          if (action === "register" || action === "re_register") targetId = parsePayload().executorId;
          else if (["update_capabilities", "add_project_scope", "revoke"].includes(action)) targetId = body.executor_id || body.executorId;
          else if (action === "approve_request" && reviewRequestId) targetId = registry.getEnrollmentRequest(reviewRequestId)?.spec.executorId;
          if (typeof targetId !== "string" || !targetId.trim()) {
            response.status(400).json({error:"Revision precondition target unavailable",code:"REGISTRY_REVISION_TARGET_INVALID"});
            return;
          }
          const actual = registry.getExecutor(targetId.trim())?.revision ?? null;
          if (actual !== expected) {
            response.status(409).json({error:"Registry revision changed; inspect current state before a new decision",
              code:"REGISTRY_REVISION_CONFLICT",expectedRevision:expected,actualRevision:actual});
            return;
          }
        }
        let result: Record<string, unknown>;
        switch (action) {
          case "list":
            result = {
              success: true,
              executors: registry.listExecutors(),
              enrollmentRequests: registry.listEnrollmentRequests(),
            };
            break;
          case "inspect": {
            const executorId = String(body.executor_id || body.executorId || "").trim();
            if (!executorId) throw new Error("executorId required");
            const executor = registry.getExecutor(executorId);
            if (!executor) {
              response.status(404).json({ error: `Unknown executor: ${executorId}` });
              return;
            }
            result = { success: true, executor };
            break;
          }
          case "bootstrap_defaults":
            result = { success: true, executors: registry.bootstrapDefaults("operator-http") };
            break;
          case "register":
          case "re_register":
            result = { success: true, executor: registry.registerByOperator(parsePayload(), "operator-http") };
            break;
          case "update_capabilities": {
            const executorId = String(body.executor_id || body.executorId || "").trim();
            if (!executorId) throw new Error("executorId required");
            result = {
              success: true,
              executor: registry.updateCapabilitiesByOperator(executorId, parsePayload(), "operator-http"),
            };
            break;
          }
          case "add_project_scope": {
            const executorId = String(body.executor_id || body.executorId || "").trim();
            if (!executorId) throw new Error("executorId required");
            result = {
              success: true,
              executor: registry.upsertProjectScopeByOperator(executorId, parsePayload(), "operator-http"),
            };
            break;
          }
          case "approve_request": {
            if (!reviewRequestId) {
              response.status(400).json({ error: "Valid requestId required", code: "ENROLLMENT_REQUEST_ID_INVALID" });
              return;
            }
            const enrollment = registry.getEnrollmentRequest(reviewRequestId);
            if (!enrollment) {
              response.status(404).json({ error: "Unknown enrollment request", code: "ENROLLMENT_NOT_FOUND" });
              return;
            }
            if (enrollment.state === "REJECTED") {
              response.status(409).json({ error: "Enrollment was rejected", code: "ENROLLMENT_REJECTED" });
              return;
            }
            const alreadyApproved = enrollment.state === "APPROVED";
            // Reconcile an already-approved request without repeating the registration.
            if (!alreadyApproved) registry.approveRequestByOperator(reviewRequestId, "operator-http");
            const actual = registry.getEnrollmentRequest(reviewRequestId);
            const executor = registry.getExecutor(enrollment.spec.executorId);
            if (actual?.state !== "APPROVED" || executor?.effectiveStatus !== "active" || executor.roleSha256 !== enrollment.roleSha256) {
              response.status(409).json({ error: "Enrollment readback mismatch", code: "ENROLLMENT_READBACK_MISMATCH" });
              return;
            }
            result = { success: true, requestId: reviewRequestId, enrollmentState: actual.state, approvalVerified: true, alreadyApproved, executor };
            break;
          }
          case "revoke": {
            const executorId = String(body.executor_id || body.executorId || "").trim();
            const reason = String(body.reason || "operator_revoked").trim();
            if (!executorId) throw new Error("executorId required");
            result = {
              success: true,
              executor: registry.revokeByOperator(executorId, reason, "operator-http"),
            };
            break;
          }
          default:
            response.status(400).json({ error: `Unsupported action: ${action || "missing"}` });
            return;
        }
        response.json({ ...result, action, revisionProtocol: "executor-registry-cas-v1",
          ...(hasPrecondition ? {revisionPreconditionVerified:true} : {}) });
      } catch (error) {
        response.status(400).json({ error: error instanceof Error ? error.message : String(error) });
      }
    },
  );
}
