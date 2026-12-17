import { createHash, createHmac, timingSafeEqual } from "node:crypto";

import type { RequestHandler } from "express";
import type { OAuthTokenVerifier } from "@modelcontextprotocol/sdk/server/auth/provider.js";
import type { AuthInfo } from "@modelcontextprotocol/sdk/server/auth/types.js";

import type { AppConfig } from "./config.js";

export function tokensEqual(actual: string, expected: string): boolean {
  const actualBuffer = Buffer.from(actual);
  const expectedBuffer = Buffer.from(expected);
  return (
    actualBuffer.length === expectedBuffer.length &&
    timingSafeEqual(actualBuffer, expectedBuffer)
  );
}

export function authenticatedSubject(extra: {
  authInfo?: { clientId?: string; extra?: Record<string, unknown> };
}): string {
  const authInfo = extra?.authInfo;
  if (!authInfo) {
    throw new Error("Authentication required");
  }
  const connectionSubject = authInfo.extra?.connectionSubject;
  if (typeof connectionSubject === "string" && connectionSubject.trim()) {
    return connectionSubject.trim();
  }
  const clientId = authInfo.clientId;
  if (typeof clientId === "string" && clientId.trim()) {
    return clientId.trim();
  }
  throw new Error("Authentication required: missing subject identifier");
}

function attachAuthInfo(request: Parameters<RequestHandler>[0], info: AuthInfo): void {
  (request as Parameters<RequestHandler>[0] & { auth?: AuthInfo }).auth = info;
}

function staticClientId(token: string): string {
  return `static:${createHash("sha256").update(token).digest("hex").slice(0, 24)}`;
}

const DELEGATED_SUBJECT_RE = /^(?:oauth:[a-f0-9]{64}|static:[a-f0-9]{24})$/;
const LOOPBACK_ADDRS = new Set(["127.0.0.1", "::1", "::ffff:127.0.0.1"]);

export function signLoopbackDelegation(
  key: string,
  subjectId: string,
  timestampMs: number,
  method: string,
  requestPath: string,
): string {
  return createHmac("sha256", key)
    .update(`${subjectId}\n${timestampMs}\n${method.toUpperCase()}\n${requestPath}`)
    .digest("hex");
}

export function verifyLoopbackDelegation(
  request: Parameters<RequestHandler>[0],
  delegationKey?: string,
  nowMs = Date.now(),
): AuthInfo | undefined {
  if (!delegationKey || delegationKey.length < 32) return undefined;
  if (!LOOPBACK_ADDRS.has(request.socket?.remoteAddress ?? "")) return undefined;
  const subject = request.header("x-coka-delegation-subject")?.trim();
  const tsRaw = request.header("x-coka-delegation-ts")?.trim();
  const sig = request.header("x-coka-delegation-sig")?.trim();
  if (!subject || !tsRaw || !sig || !DELEGATED_SUBJECT_RE.test(subject)) return undefined;
  const ts = Number(tsRaw);
  if (!Number.isSafeInteger(ts) || Math.abs(nowMs - ts) > 60_000) return undefined;
  const expected = signLoopbackDelegation(delegationKey, subject, ts, request.method, request.path);
  if (!tokensEqual(sig, expected)) return undefined;
  return {
    token: `delegated:${subject}`,
    clientId: subject,
    scopes: ["mcp:tools"],
    expiresAt: Math.floor((ts + 60_000) / 1000),
    extra: { connectionSubject: subject, delegated: true },
  };
}

function oauthResourceMetadataUrl(config: AppConfig): string {
  const resource = new URL(config.oauthResourceUrl!);
  const suffix = resource.pathname === "/" ? "" : resource.pathname;
  return new URL(`/.well-known/oauth-protected-resource${suffix}`, resource).href;
}

export function createBearerAuth(
  config: AppConfig,
  oauthVerifier?: OAuthTokenVerifier,
): RequestHandler {
  return async (request, response, next) => {
    if (config.allowNoAuth && !config.authToken && !oauthVerifier) {
      next();
      return;
    }

    const authorization = request.header("authorization");
    const match = authorization?.match(/^Bearer\s+(.+)$/i);
    const suppliedToken = match?.[1];
    if (suppliedToken && config.authToken && tokensEqual(suppliedToken, config.authToken)) {
      const delegated = verifyLoopbackDelegation(request, config.delegationKey);
      if (
        (request.header("x-coka-delegation-subject") || request.header("x-coka-delegation-sig")) &&
        !delegated
      ) {
        response.status(401).json({
          jsonrpc: "2.0",
          error: { code: -32001, message: "Invalid delegation signature" },
          id: null,
        });
        return;
      }
      attachAuthInfo(
        request,
        delegated ?? {
          token: suppliedToken,
          clientId: staticClientId(suppliedToken),
          scopes: ["mcp:tools"],
        },
      );
      next();
      return;
    }

    if (suppliedToken && oauthVerifier && config.oauthResourceUrl) {
      try {
        const authInfo = await oauthVerifier.verifyAccessToken(suppliedToken);
        const expectedResource = new URL(config.oauthResourceUrl).href;
        if (
          authInfo.expiresAt !== undefined &&
          authInfo.expiresAt > Date.now() / 1000 &&
          authInfo.resource?.href === expectedResource &&
          authInfo.scopes.includes("mcp:tools")
        ) {
          attachAuthInfo(request, authInfo);
          next();
          return;
        }
      } catch {
        // Return the same challenge for every invalid token.
      }
    }

    const challenge = config.oauthEnabled
      ? `Bearer realm="cokacremote", error="invalid_token", scope="mcp:tools", resource_metadata="${oauthResourceMetadataUrl(config)}"`
      : 'Bearer realm="cokacremote"';
    response.status(401).set("WWW-Authenticate", challenge).json({
      jsonrpc: "2.0",
      error: { code: -32001, message: "Unauthorized" },
      id: null,
    });
  };
}

export function createHostValidation(config: AppConfig): RequestHandler {
  return (request, response, next) => {
    if (!config.allowedHosts || config.allowedHosts.length === 0) {
      next();
      return;
    }
    const rawHost = request.header("host");
    let hostname = "";
    try {
      hostname = new URL(`http://${rawHost ?? ""}`).hostname.toLowerCase();
    } catch {
      // The empty value is rejected below.
    }
    if (!config.allowedHosts.includes(hostname)) {
      response.status(403).json({
        jsonrpc: "2.0",
        error: { code: -32002, message: "Host header is not allowed" },
        id: null,
      });
      return;
    }
    next();
  };
}
