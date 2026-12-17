import type { AddressInfo } from "node:net";
import { createServer } from "node:net";
import os from "node:os";

import express from "express";
import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { AccountProfiles } from "../extensions/runtime/account-profiles.js";
import { registerAccountProfileRoutes } from "../extensions/runtime/account-profiles-http.js";
import { loadRuntimeConfig as loadConfig, type AppConfig } from "../extensions/runtime/config.js";

async function reservePort(): Promise<number> {
  const server = createServer();
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  const port = (server.address() as AddressInfo).port;
  await new Promise<void>((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()));
  });
  return port;
}

describe("HTTP operator routes (/accounts)", () => {
  let app: express.Express;
  let httpServer: Server;
  let baseUrl: string;
  let profiles: AccountProfiles;
  let config: AppConfig;
  const approvalKey = "synthetic-operator-approval-key-12345";

  beforeAll(async () => {
    const port = await reservePort();
    baseUrl = `http://127.0.0.1:${port}`;

    config = loadConfig(
      {
        MCP_OAUTH_ENABLED: "true",
        MCP_OAUTH_APPROVAL_KEY: approvalKey,
        MCP_PUBLIC_URL: baseUrl,
      },
      os.tmpdir(),
    );

    profiles = new AccountProfiles();
    profiles.register("sub-alpha", "Alpha Subject", "work");
    profiles.register("sub-beta", "Beta Subject", "codex");

    app = express();
    registerAccountProfileRoutes(app, config, profiles);

    await new Promise<void>((resolve) => {
      httpServer = app.listen(port, "127.0.0.1", () => resolve());
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      httpServer.close((err) => (err ? reject(err) : resolve()));
    });
  });

  it("limits the interactive form script to a per-response nonce", async () => {
    const response = await fetch(`${baseUrl}/accounts`);
    const page = await response.text();
    const nonce = page.match(/<script nonce="([A-Za-z0-9+/=]+)">/)?.[1];
    expect(nonce).toBeTruthy();
    expect(response.headers.get("content-security-policy")).toContain(`script-src 'nonce-${nonce}'`);
    expect(page).toContain('id="account-result"');
    expect(page).toContain('textContent');
    expect(page).not.toContain("innerHTML");
  });

  it("serves the existing proxy approval prefix with a working form action", async () => {
    const page = await fetch(`${baseUrl}/approvals/accounts`);
    expect(page.status).toBe(200);
    expect(await page.text()).toContain('action="/approvals/accounts"');
    const result = await fetch(`${baseUrl}/approvals/accounts`, {method:"POST",headers:{accept:"application/json","content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({access_key:approvalKey,action:"inspect"}).toString()});
    expect(result.status).toBe(200);
  });

  it("renders operator form only without disclosing registry details on unauthenticated GET", async () => {
    const response = await fetch(`${baseUrl}/accounts`);
    expect(response.status).toBe(200);
    const html = await response.text();

    expect(html).toContain("오퍼레이터 인증키");
    expect(html).toContain('<input id="access_key" name="access_key" type="password"');
    expect(html).not.toContain("sub-alpha");
    expect(html).not.toContain("sub-beta");
    expect(html).not.toContain("Alpha Subject");
  });

  it("rejects POST with invalid access_key and performs no mutation (HTTPwrongkeynoMutation)", async () => {
    expect(profiles.canAccess("sub-alpha", "sub-beta")).toBe(false);

    const response = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        access_key: "wrong-synthetic-key",
        action: "link",
        anchor_subject: "sub-alpha",
        target_subject: "sub-beta",
      }).toString(),
    });

    expect(response.status).toBe(401);
    expect(await response.json()).toMatchObject({ error: "Unauthorized" });
    expect(profiles.canAccess("sub-alpha", "sub-beta")).toBe(false);
  });

  it("rejects request when Origin header does not match Host (Originreject)", async () => {
    const response = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        origin: "http://attacker.example.com",
      },
      body: new URLSearchParams({
        access_key: approvalKey,
        action: "inspect",
      }).toString(),
    });

    expect(response.status).toBe(403);
    expect(await response.text()).toContain("Forbidden");
  });

  it("rejects payload exceeding 16KB limit", async () => {
    const oversizedData = "x".repeat(17 * 1024);
    const response = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        "content-length": String(Buffer.byteLength(oversizedData)),
      },
      body: oversizedData,
    });
    expect(response.status).toBe(413);
  });

  it("executes inspect, link, unlink, and assign_legacy with valid key and without echoing key", async () => {
    const inspectResponse = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        access_key: approvalKey,
        action: "inspect",
        subject_id: "sub-alpha",
      }).toString(),
    });

    expect(inspectResponse.status).toBe(200);
    const inspectBody = await inspectResponse.text();
    expect(inspectBody).not.toContain(approvalKey);
    const inspectJson = JSON.parse(inspectBody);
    expect(inspectJson.success).toBe(true);
    expect(inspectJson.inspectedSubject).toMatchObject({
      subjectId: "sub-alpha",
      label: "Alpha Subject",
    });

    const linkResponse = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        access_key: approvalKey,
        action: "link",
        anchor_subject: "sub-alpha",
        target_subject: "sub-beta",
      }).toString(),
    });
    expect(linkResponse.status).toBe(200);
    expect(profiles.canAccess("sub-alpha", "sub-beta")).toBe(true);
    const linkBody = await linkResponse.text();
    expect(linkBody).not.toContain(approvalKey);

    const unlinkResponse = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        access_key: approvalKey,
        action: "unlink",
        subject_id: "sub-beta",
      }).toString(),
    });
    expect(unlinkResponse.status).toBe(200);
    expect(profiles.canAccess("sub-alpha", "sub-beta")).toBe(false);
    const unlinkBody = await unlinkResponse.text();
    expect(unlinkBody).not.toContain(approvalKey);

    const planSha = "b".repeat(64);
    const legacyResponse = await fetch(`${baseUrl}/accounts`, {
      method: "POST",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        accept: "application/json",
      },
      body: new URLSearchParams({
        access_key: approvalKey,
        action: "assign_legacy",
        workflow_id: "wf-migration-42",
        owner_subject: "sub-alpha",
        project_id: "proj-legacy",
        plan_sha256: planSha,
      }).toString(),
    });
    expect(legacyResponse.status).toBe(200);
    expect(profiles.legacyOwner("wf-migration-42")?.subjectId).toBe("sub-alpha");
    expect(await legacyResponse.text()).not.toContain(approvalKey);
  });
});
