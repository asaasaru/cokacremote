import {randomBytes} from "node:crypto";
import express, { type Express, type Request, type Response } from "express";

import type { AccountProfiles } from "./account-profiles.js";
import { tokensEqual } from "../../src/auth.js";
import type { AppConfig } from "./config.js";

const MAX_PAYLOAD_BYTES = 16 * 1024;
const ACCOUNT_ROUTES = ["/accounts", "/approvals/accounts"];

function escapeHtml(value: unknown): string {
  if (typeof value !== "string") {
    return "";
  }
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function validatePayloadSize(request: Request, response: Response): boolean {
  const contentLengthHeader = request.header("content-length");
  if (contentLengthHeader) {
    const length = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(length) && length > MAX_PAYLOAD_BYTES) {
      response
        .status(413)
        .type("text/plain")
        .send("Payload Too Large: maximum 16KB allowed");
      return false;
    }
  }
  return true;
}

function validateOriginAndHost(request: Request, response: Response): boolean {
  const origin = request.header("origin");
  if (!origin) {
    return true;
  }
  try {
    const originUrl = new URL(origin);
    const hostHeader = request.header("host");
    if (
      !hostHeader ||
      originUrl.host.toLowerCase() !== hostHeader.toLowerCase()
    ) {
      response
        .status(403)
        .type("text/plain")
        .send("Forbidden: Origin does not match Host");
      return false;
    }
    return true;
  } catch {
    response
      .status(403)
      .type("text/plain")
      .send("Forbidden: Invalid Origin header");
    return false;
  }
}

function renderOperatorPage(errorMessage?: string, nonce = ""): string {
  return `<!doctype html>
<html lang="ko">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>계정 프로필 관리자</title>
  <style>
    :root { color-scheme: dark; font-family: ui-sans-serif, system-ui, sans-serif; }
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0b1020; color: #e8ecf5; }
    main { width: min(480px, calc(100vw - 40px)); padding: 28px; border: 1px solid #2a3550; border-radius: 16px; background: #121a2d; box-shadow: 0 20px 70px #0008; }
    h1 { margin: 0 0 12px; font-size: 20px; }
    p { color: #b8c1d8; line-height: 1.55; }
    .error { color: #ff9f9f; font-weight: 650; }
    label { display: block; margin: 16px 0 6px; font-weight: 650; font-size: 14px; }
    input, select { box-sizing: border-box; width: 100%; padding: 10px; border: 1px solid #52617d; border-radius: 8px; background: #0b1020; color: white; font: inherit; }
    button { width: 100%; margin-top: 20px; padding: 12px; border: 0; border-radius: 8px; background: #5b8cff; color: white; font: inherit; font-weight: 700; cursor: pointer; }
  </style>
</head>
<body>
  <main>
    <h1>계정 프로필 관리자 (Operator)</h1>
    <p>오퍼레이터 인증키를 입력하여 계정 프로필 관리 작업을 수행합니다.</p>
    ${errorMessage ? `<p class="error">${escapeHtml(errorMessage)}</p>` : ""}
    <form method="post" action="/approvals/accounts" autocomplete="off">
      <label for="access_key">오퍼레이터 인증키</label>
      <input id="access_key" name="access_key" type="password" required autofocus autocomplete="current-password">

      <label for="action">작업 선택</label>
      <select id="action" name="action" required>
        <option value="inspect">조회 (inspect)</option>
        <option value="link">그룹 연결 (link)</option>
        <option value="unlink">그룹 분리 (unlink)</option>
        <option value="assign_legacy">레거시 소유권 지정 (assign_legacy)</option>
      </select>

      <label for="subject_id">주체 ID (subject_id - inspect / unlink용)</label>
      <input id="subject_id" name="subject_id" type="text">

      <label for="anchor_subject">기준 주체 ID (anchor_subject - link용)</label>
      <input id="anchor_subject" name="anchor_subject" type="text">

      <label for="target_subject">대상 주체 ID (target_subject - link용)</label>
      <input id="target_subject" name="target_subject" type="text">

      <label for="workflow_id">워크플로우 ID (workflow_id - assign_legacy용)</label>
      <input id="workflow_id" name="workflow_id" type="text" placeholder="wf-...">

      <label for="owner_subject">소유 주체 ID (owner_subject - assign_legacy용)</label>
      <input id="owner_subject" name="owner_subject" type="text">

      <label for="project_id">프로젝트 ID (project_id - assign_legacy용)</label>
      <input id="project_id" name="project_id" type="text">

      <label for="plan_sha256">플랜 SHA256 (plan_sha256 - assign_legacy용)</label>
      <input id="plan_sha256" name="plan_sha256" type="text" maxlength="64">

      <button type="submit">작업 실행</button>
    </form>
    <pre id="account-result" role="status" aria-live="polite" style="white-space:pre-wrap;overflow-wrap:anywhere"></pre>
  </main>
  <script nonce="${nonce}">
    const form = document.querySelector('form');
    const result = document.getElementById('account-result');
    form.addEventListener('submit', async (event) => {
      event.preventDefault();
      const button = form.querySelector('button');
      button.disabled = true;
      result.textContent = '처리 중…';
      try {
        const response = await fetch(form.getAttribute('action'), {
          method: 'POST', credentials: 'same-origin',
          headers: {'Accept':'application/json','Content-Type':'application/x-www-form-urlencoded'},
          body: new URLSearchParams(new FormData(form)).toString()
        });
        const data = await response.json();
        result.textContent = response.ok ? '처리 완료\\n' + JSON.stringify(data, null, 2) : '처리 실패: ' + (data.error || '요청을 확인해 주세요.');
      } catch {
        result.textContent = '요청을 완료하지 못했습니다. 연결 상태를 확인해 주세요.';
      } finally {
        form.querySelector('#access_key').value = '';
        button.disabled = false;
      }
    });
  </script>
</body>
</html>`;
}

export function registerAccountProfileRoutes(
  app: Express,
  config: AppConfig,
  profiles: AccountProfiles,
): void {
  app.use(ACCOUNT_ROUTES, (_request, response, next) => {
    const nonce = randomBytes(18).toString("base64");
    response.locals.accountNonce = nonce;
    response.set({"Cache-Control":"no-store", "Referrer-Policy":"no-referrer", "X-Content-Type-Options":"nosniff", "Content-Security-Policy":`default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`});
    next();
  });
  app.get(ACCOUNT_ROUTES, (_request, response) => {
    response.type("html").send(renderOperatorPage(undefined, response.locals.accountNonce));
  });

  app.post(ACCOUNT_ROUTES, express.urlencoded({extended:false, limit: "16kb"}), (request, response) => {
    if (!validatePayloadSize(request, response)) {
      return;
    }
    if (!validateOriginAndHost(request, response)) {
      return;
    }

    const accessKey =
      typeof request.body?.access_key === "string"
        ? request.body.access_key
        : undefined;

    if (
      !config.oauthApprovalKey ||
      !accessKey ||
      !tokensEqual(accessKey, config.oauthApprovalKey)
    ) {
      if (request.accepts(["html", "json"]) === "json") {
        response.status(401).json({ error: "Unauthorized" });
        return;
      }
      response
        .status(401)
        .type("html")
        .send(renderOperatorPage("인증키가 올바르지 않습니다.", response.locals.accountNonce));
      return;
    }

    const action = request.body?.action;
    const wantsJson = request.accepts(["html", "json"]) === "json";

    try {
      switch (action) {
        case "inspect": {
          const subjectId =
            typeof request.body?.subject_id === "string" &&
            request.body.subject_id.trim()
              ? request.body.subject_id.trim()
              : undefined;
          const details = profiles.inspect(subjectId);
          if (wantsJson) {
            response.json({ success: true, ...details });
            return;
          }
          const safeOutput = escapeHtml(JSON.stringify(details, null, 2));
          response.type("html").send(`<!doctype html>
<html lang="ko">
<head><meta charset="utf-8"><title>조회 결과</title></head>
<body style="background:#0b1020;color:#e8ecf5;font-family:sans-serif;padding:24px;">
  <h2>프로필 조회 결과</h2>
  <pre style="background:#121a2d;padding:16px;border-radius:8px;">${safeOutput}</pre>
  <p><a href="/approvals/accounts" style="color:#5b8cff;">뒤로 가기</a></p>
</body></html>`);
          return;
        }

        case "link": {
          const anchorSubject = String(request.body?.anchor_subject || "").trim();
          const targetSubject = String(request.body?.target_subject || "").trim();
          profiles.link(anchorSubject, targetSubject);
          const result = {
            success: true,
            action: "link",
            anchorSubject,
            targetSubject,
          };
          if (wantsJson) {
            response.json(result);
            return;
          }
          response.type("html").send(`<!doctype html>
<html lang="ko">
<body style="background:#0b1020;color:#e8ecf5;font-family:sans-serif;padding:24px;">
  <h2>연결 완료</h2>
  <p>기준: ${escapeHtml(anchorSubject)} &lt;- 대상: ${escapeHtml(targetSubject)}</p>
  <p><a href="/approvals/accounts" style="color:#5b8cff;">뒤로 가기</a></p>
</body></html>`);
          return;
        }

        case "unlink": {
          const subjectId = String(request.body?.subject_id || "").trim();
          profiles.unlink(subjectId);
          const result = { success: true, action: "unlink", subjectId };
          if (wantsJson) {
            response.json(result);
            return;
          }
          response.type("html").send(`<!doctype html>
<html lang="ko">
<body style="background:#0b1020;color:#e8ecf5;font-family:sans-serif;padding:24px;">
  <h2>분리 완료</h2>
  <p>주체: ${escapeHtml(subjectId)}</p>
  <p><a href="/approvals/accounts" style="color:#5b8cff;">뒤로 가기</a></p>
</body></html>`);
          return;
        }

        case "assign_legacy": {
          const workflowId = String(request.body?.workflow_id || "").trim();
          const ownerSubject = String(request.body?.owner_subject || "").trim();
          const projectId = String(request.body?.project_id || "").trim();
          const planSha256 = String(request.body?.plan_sha256 || "").trim();
          profiles.assignLegacy(
            workflowId,
            ownerSubject,
            projectId,
            planSha256,
          );
          const result = {
            success: true,
            action: "assign_legacy",
            workflowId,
            ownerSubject,
            projectId,
          };
          if (wantsJson) {
            response.json(result);
            return;
          }
          response.type("html").send(`<!doctype html>
<html lang="ko">
<body style="background:#0b1020;color:#e8ecf5;font-family:sans-serif;padding:24px;">
  <h2>레거시 소유권 지정 완료</h2>
  <p>워크플로우: ${escapeHtml(workflowId)} | 소유자: ${escapeHtml(ownerSubject)}</p>
  <p><a href="/approvals/accounts" style="color:#5b8cff;">뒤로 가기</a></p>
</body></html>`);
          return;
        }

        default: {
          response
            .status(400)
            .json({ error: "Unsupported or missing action" });
          return;
        }
      }
    } catch (error) {
      const message =
        error instanceof Error ? error.message : "Operator action failed";
      if (wantsJson) {
        response.status(400).json({ error: message });
        return;
      }
      response
        .status(400)
        .type("html")
        .send(renderOperatorPage(`작업 실패: ${message}`, response.locals.accountNonce));
    }
  });
}
