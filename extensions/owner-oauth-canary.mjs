/**
 * Owner-run, one-shot OAuth canary for the existing Coka server.
 * Uses the official SDK's authorization-code/PKCE flow. Never imports other
 * clients' credentials, exposes host tools, changes grants, or deploys.
 */
import { createServer } from "node:http";
import { randomBytes } from "node:crypto";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { UnauthorizedError } from "@modelcontextprotocol/sdk/client/auth.js";
import { NativeReadClient, unpack } from "../dist/src/native-read-client.js";
import { bindNativeMcpTransport } from "../dist/src/native-mcp-transport.js";
const endpoint = new URL("https://mcp.asarubiya.com/mcp");
const request = { op: "stat", path: "README.md" };
const projectId = "connector";
let stage = "arguments";
let failureReason = "unexpected_error";
let lastHttpStatus;
async function main() {
    if (process.argv.slice(2).join(" ") !== "--authorize")
        throw Error("Run in the owner's own terminal with --authorize");
    const state = randomBytes(32).toString("base64url");
    let resolveCode, rejectCode;
    const codePromise = new Promise((resolve, reject) => { resolveCode = resolve; rejectCode = reject; });
    // Handle possible cancellation before the SDK has requested a redirect.
    void codePromise.catch(() => { });
    let callback, callbackReceived = false, authorizationRequested = false;
    const server = createServer((req, res) => {
        let url;
        try { url = new URL(req.url ?? "/", "http://127.0.0.1"); }
        catch { res.statusCode = 400; res.end("Invalid callback."); return; }
        res.setHeader("Content-Type", "text/plain; charset=utf-8");
        res.setHeader("Cache-Control", "no-store");
        if (!callback || req.method !== "GET" || req.headers.host !== callback.host ||
            url.pathname !== callback.pathname || !authorizationRequested ||
            url.searchParams.get("state") !== state || callbackReceived) {
            res.statusCode = 400;
            res.end("Invalid OAuth callback.");
            return;
        }
        callbackReceived = true;
        const code = url.searchParams.get("code");
        if (url.searchParams.has("error") || !code) {
            res.statusCode = 400;
            res.end("Authorization not completed.");
            failureReason = "authorization_declined_or_missing_code";
            rejectCode(Error("Owner authorization declined or unavailable"));
            return;
        }
        res.end("Authorization received. Return to the local terminal.");
        resolveCode(code);
    });
    let info, tokens, verifier;
    const clients = [];
    let timer;
    try {
        stage = "callback_listener";
        await new Promise((resolve, reject) => {
            server.once("error", reject);
            server.listen(0, "127.0.0.1", () => resolve());
        });
        const addr = server.address();
        if (!addr || typeof addr === "string")
            throw Error("Loopback callback unavailable");
        callback = new URL("http://127.0.0.1:" + addr.port + "/oauth/callback");
        const metadata = { client_name: "Coka Next owner canary",
            redirect_uris: [callback.href], token_endpoint_auth_method: "none",
            grant_types: ["authorization_code"], response_types: ["code"] };
        const provider = {
            get redirectUrl() { return callback; },
            get clientMetadata() { return metadata; },
            state: () => state,
            clientInformation: () => info,
            saveClientInformation: v => { info = v; },
            tokens: () => tokens,
            saveTokens: v => { tokens = v; },
            saveCodeVerifier: v => { verifier = v; },
            codeVerifier: () => { if (!verifier)
                throw Error("Missing PKCE verifier"); return verifier; },
            redirectToAuthorization: url => {
                if (url.origin !== endpoint.origin || url.username || url.password || url.searchParams.get("state") !== state)
                    throw Error("Unexpected OAuth issuer/state");
                if (authorizationRequested)
                    throw Error("Repeated authorization request");
                authorizationRequested = true;
                timer = setTimeout(() => {
                    failureReason = "authorization_timeout";
                    rejectCode(Error("Owner authorization timed out"));
                }, 300000);
                console.log("Open this official authorization URL in your own local browser:\n" + url.href);
                console.log("Complete this request within 5 minutes while this terminal is running. Use only this request.");
            }
        };
        const transport = () => new StreamableHTTPClientTransport(endpoint, { authProvider: provider,
            redirectPolicy: "same-origin", fetch: async (input, init) => {
                const url = new URL(String(input));
                if (url.origin !== endpoint.origin || url.username || url.password)
                    throw Error("Unexpected OAuth/MCP origin");
                const response = await fetch(url, { ...init, redirect: "error", signal: init?.signal ? AbortSignal.any([init.signal, AbortSignal.timeout(30000)]) : AbortSignal.timeout(30000) });
                lastHttpStatus = response.status;
                return response;
            } });
        const newClient = () => { const c = new Client({ name: "coka-next-owner-canary", version: "1.0.0" }); clients.push(c); return c; };
        let c = newClient();
        const first = transport();
        stage = "initial_connection";
        try {
            await c.connect(first, { timeout: 30000 });
        }
        catch (e) {
            if (!(e instanceof UnauthorizedError) || !authorizationRequested)
                throw e;
            stage = "waiting_for_browser";
            const code = await codePromise;
            clearTimeout(timer);
            stage = "token_exchange";
            await first.finishAuth(code);
            await c.close();
            stage = "authenticated_connection";
            c = newClient();
            await c.connect(transport(), { timeout: 30000 });
        }
        stage = "account_status";
        const account = unpack(await c.callTool({ name: "account_status", arguments: {} }));
        // A profile is optional metadata, not an authorization grant.
        // The authenticated subject returned by account_status is authoritative;
        // execution_preflight and the actual Native operation enforce access.
        if (typeof account.subjectId !== "string" || !account.subjectId) {
            failureReason = "authenticated_subject_missing";
            throw Error("Authenticated subject unavailable");
        }
        console.log(JSON.stringify({ authenticated: true, profileRegistered: account.registered === true }));
        stage = "native_preflight";
        const pre = unpack(await c.callTool({ name: "execution_preflight", arguments: { projectId, request } }));
        if (pre.decision !== "ALLOW" || pre.projectId !== projectId || typeof pre.deviceId !== "string" || !pre.deviceId) {
            failureReason = ["DENY", "APPROVAL_REQUIRED", "REGISTRATION_REQUIRED"].includes(pre.decision) ? pre.decision : "native_preflight_unverified";
            throw Error("Existing Native authority has not admitted the read canary");
        }
        const reader = new NativeReadClient(bindNativeMcpTransport(c), { projectId, deviceId: pre.deviceId, subjectId: account.subjectId });
        stage = "native_receipt";
        const result = await reader.submit(request);
        if (result.kind !== "observed" || result.observation.state !== "succeeded") {
            console.log(JSON.stringify({ authenticated: true, verifiedNativeRead: false, kind: result.kind,
                ...("requestId" in result ? { requestId: result.requestId } : {}) }));
            process.exitCode = 1;
            return;
        }
        console.log(JSON.stringify({ authenticated: true, verifiedNativeRead: true, projectId, requestId: result.requestId,
            mutation: false, productionCutover: false }));
    }
    finally {
        if (timer)
            clearTimeout(timer);
        for (const c of clients)
            await c.close().catch(() => { });
        tokens = undefined;
        info = undefined;
        verifier = undefined;
        server.closeAllConnections();
        if (server.listening)
            await new Promise(resolve => server.close(() => resolve()));
    }
}
main().catch(error => {
    const errorType = ["Error", "UnauthorizedError", "McpError", "StreamableHTTPError", "TypeError", "AbortError", "TimeoutError"].includes(error?.name) ? error.name : "OtherError";
    console.error(JSON.stringify({ completed: false, stage, reason: stage === "arguments" ? "explicit_opt_in_required" : failureReason, errorType, ...(Number.isInteger(lastHttpStatus) ? {lastHttpStatus} : {}), automaticRetry: false }));
    process.exitCode = 1;
});
