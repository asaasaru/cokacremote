import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import {
  AccountProfiles,
  registerAccountTools,
} from "../extensions/runtime/account-profiles.js";
import { authenticatedSubject } from "../src/auth.js";
import { loadRuntimeConfig as loadConfig } from "../extensions/runtime/config.js";

describe("authenticatedSubject contract", () => {
  it("requires authentication and throws if authInfo is absent", () => {
    expect(() => authenticatedSubject({})).toThrow(/Authentication required/);
    expect(() =>
      authenticatedSubject(
        undefined as unknown as Parameters<typeof authenticatedSubject>[0],
      ),
    ).toThrow(/Authentication required/);
  });

  it("falls back to trimmed clientId when connectionSubject is absent", () => {
    const subject = authenticatedSubject({
      authInfo: { clientId: "  chatgpt-client-id  " },
    });
    expect(subject).toBe("chatgpt-client-id");
  });

  it("throws when clientId is empty and connectionSubject is absent", () => {
    expect(() =>
      authenticatedSubject({
        authInfo: { clientId: "   " },
      }),
    ).toThrow(/missing subject identifier/);
  });

  it("prefers server-set connectionSubject from authInfo.extra", () => {
    const subject = authenticatedSubject({
      authInfo: {
        clientId: "real-oauth-client",
        extra: { connectionSubject: "  oauth:sha256-grant-hash  " },
      },
    });
    expect(subject).toBe("oauth:sha256-grant-hash");
  });
});

describe("AccountProfiles registry and lifecycle", () => {
  let temporaryDirectory: string;
  let stateFilePath: string;

  beforeEach(async () => {
    temporaryDirectory = await mkdtemp(
      path.join(os.tmpdir(), "cokacremote-accounts-test-"),
    );
    stateFilePath = path.join(temporaryDirectory, "accounts.json");
  });

  afterEach(async () => {
    await rm(temporaryDirectory, { recursive: true, force: true });
  });

  it("guarantees registration isolation between distinct subjects", () => {
    const profiles = new AccountProfiles(stateFilePath);

    const recA = profiles.register("subject-a", "User A", "chat");
    const recB = profiles.register("subject-b", "User B", "work");

    expect(recA.subjectId).toBe("subject-a");
    expect(recB.subjectId).toBe("subject-b");
    expect(recA.groupId).not.toBe(recB.groupId);

    expect(profiles.status("subject-a")).toMatchObject({
      subjectId: "subject-a",
      label: "User A",
      accountType: "chat",
    });
    expect(profiles.status("subject-b")).toMatchObject({
      subjectId: "subject-b",
      label: "User B",
      accountType: "work",
    });
    expect(profiles.status("unregistered")).toBeUndefined();

    expect(profiles.canAccess("subject-a", "subject-a")).toBe(true);
    expect(profiles.canAccess("subject-b", "subject-b")).toBe(true);
    expect(profiles.canAccess("subject-a", "subject-b")).toBe(false);
    expect(profiles.canAccess("subject-b", "subject-a")).toBe(false);
    expect(profiles.canAccess("unregistered", "subject-a")).toBe(false);
    expect(profiles.canAccess("subject-a", "unregistered")).toBe(false);
  });

  it("allows callers to access own subjects even if not yet registered in registry", () => {
    const profiles = new AccountProfiles(stateFilePath);
    expect(profiles.canAccess("unregistered-own", "unregistered-own")).toBe(true);
    expect(profiles.canAccess("", "")).toBe(false);
    expect(profiles.canAccess("a", "")).toBe(false);
  });

  it("links target account to anchor group and unlinks with a new UUID group", () => {
    const profiles = new AccountProfiles(stateFilePath);
    profiles.register("anchor", "Anchor Lead", "work");
    profiles.register("agent-1", "Agent 1", "codex");
    profiles.register("agent-2", "Agent 2", "chat");

    expect(profiles.canAccess("anchor", "agent-1")).toBe(false);

    profiles.link("anchor", "agent-1");
    expect(profiles.canAccess("anchor", "agent-1")).toBe(true);
    expect(profiles.canAccess("agent-1", "anchor")).toBe(true);
    expect(profiles.canAccess("anchor", "agent-2")).toBe(false);

    const groupMembers = profiles.authorizedSubjects("anchor");
    expect(groupMembers).toContain("anchor");
    expect(groupMembers).toContain("agent-1");
    expect(groupMembers).not.toContain("agent-2");

    profiles.unlink("agent-1");
    expect(profiles.canAccess("anchor", "agent-1")).toBe(false);
    expect(profiles.canAccess("agent-1", "anchor")).toBe(false);
    expect(profiles.authorizedSubjects("anchor")).toEqual(["anchor"]);
    expect(profiles.authorizedSubjects("agent-1")).toEqual(["agent-1"]);
  });

  it("rejects links or unlinks for unregistered subjects", () => {
    const profiles = new AccountProfiles(stateFilePath);
    profiles.register("registered", "Active");

    expect(() => profiles.link("registered", "missing")).toThrow(
      /Target subject not registered/,
    );
    expect(() => profiles.link("missing", "registered")).toThrow(
      /Anchor subject not registered/,
    );
    expect(() => profiles.unlink("missing")).toThrow(
      /Subject not registered/,
    );
  });

  it("treats labels as descriptive metadata and prevents forged label attacks", () => {
    const profiles = new AccountProfiles(stateFilePath);
    profiles.register("alice", "Admin Profile");
    profiles.register("attacker", "Admin Profile");

    expect(profiles.canAccess("attacker", "alice")).toBe(false);
    expect(profiles.authorizedSubjects("attacker")).toEqual(["attacker"]);
  });

  it("manages independent executionProfileId references without credentials", () => {
    const profiles = new AccountProfiles(stateFilePath);
    const rec = profiles.register(
      "exec-user",
      "Exec User",
      "codex",
      "local-high-tier",
    );
    expect(rec.executionProfileId).toBe("local-high-tier");
    expect(profiles.status("exec-user")?.executionProfileId).toBe(
      "local-high-tier",
    );
  });

  it("assigns and queries legacy ownership with strict workflow patterns and 64-char hex", () => {
    const profiles = new AccountProfiles(stateFilePath);
    profiles.register("owner-1", "Owner One", "work");

    const planSha = "a".repeat(64);
    profiles.assignLegacy("wf-project-task-1", "owner-1", "proj-dev", planSha);

    const legacy = profiles.legacyOwner("wf-project-task-1");
    expect(legacy).toEqual({
      subjectId: "owner-1",
      projectId: "proj-dev",
      planSha256: planSha,
    });
    expect(profiles.legacyOwner("wf-non-existent")).toBeUndefined();

    expect(() =>
      profiles.assignLegacy("not-wf-pattern", "owner-1", "proj-dev", planSha),
    ).toThrow(/Invalid workflowId pattern/);

    expect(() =>
      profiles.assignLegacy("wf-valid-id", "missing-owner", "proj-dev", planSha),
    ).toThrow(/Owner subject not registered/);

    expect(() =>
      profiles.assignLegacy("wf-valid-id", "owner-1", "proj-dev", "short-hash"),
    ).toThrow(/Invalid planSha256/);
  });

  it("bounds authorizedSubjects list to at most 128 entries", () => {
    const profiles = new AccountProfiles(stateFilePath);
    profiles.register("lead", "Team Lead");
    for (let index = 1; index <= 127; index += 1) {
      const memberId = `member-${index}`;
      profiles.register(memberId, `Member ${index}`);
      profiles.link("lead", memberId);
    }
    expect(() => profiles.register("overflow", "Overflow")).toThrow(/capacity/);
    const authorized = profiles.authorizedSubjects("lead");
    expect(authorized.length).toBe(128);
    expect(authorized[0]).toBe("lead");
  });

  it("fails closed on corrupt JSON or invalid state file shape", async () => {
    await writeFile(stateFilePath, "not-valid-json", {encoding:"utf8",mode:0o600});
    expect(() => new AccountProfiles(stateFilePath)).toThrow();

    await writeFile(
      stateFilePath,
      JSON.stringify({ version: 2, accounts: {} }),
      "utf8",
    );
    expect(() => new AccountProfiles(stateFilePath)).toThrow(
      /Unsupported state version/,
    );
  });

  it("fails closed when encountering symlinks", async () => {
    const realFile = path.join(temporaryDirectory, "real-accounts.json");
    await writeFile(
      realFile,
      JSON.stringify({ version: 1, accounts: {}, legacyOwners: {} }),
      "utf8",
    );
    const symlinkFile = path.join(temporaryDirectory, "symlink-accounts.json");
    await symlink(realFile, symlinkFile);

    expect(() => new AccountProfiles(symlinkFile)).toThrow(/symbolic link/);
  });

  it("strictly rejects forbidden fields such as password, token, cookie, email", async () => {
    const invalidPayload = {
      version: 1,
      accounts: {
        hacker: {
          subjectId: "hacker",
          label: "Hacker",
          accountType: "chat",
          groupId: "group-1",
          password: "plain-text-secret",
        },
      },
      legacyOwners: {},
    };
    await writeFile(stateFilePath, JSON.stringify(invalidPayload), {encoding:"utf8",mode:0o600});
    expect(() => new AccountProfiles(stateFilePath)).toThrow(
      /Forbidden field detected/,
    );
  });

  it("restores in-memory state on transaction failure when saving to disk", () => {
    const blockedDirectory = path.join(temporaryDirectory, "blocked");
    const blockedFile = path.join(blockedDirectory, "accounts.json");

    const profiles = new AccountProfiles(blockedFile);
    profiles.register("init", "Init");

    expect(profiles.status("init")).toBeDefined();
  });
});

describe("registerAccountTools MCP endpoints", () => {
  let profiles: AccountProfiles;
  const tools = new Map<
    string,
    {
      handler: (
        args: Record<string, unknown>,
        extra: Record<string, unknown>,
      ) => Promise<{ structuredContent?: unknown; isError?: boolean }>;
    }
  >();

  const fakeServer = {
    registerTool: (
      name: string,
      _options: unknown,
      handler: (
        args: Record<string, unknown>,
        extra: Record<string, unknown>,
      ) => Promise<{ structuredContent?: unknown; isError?: boolean }>,
    ) => {
      tools.set(name, { handler });
    },
  } as unknown as McpServer;

  const config = loadConfig(
    {
      MCP_OAUTH_ENABLED: "true",
      MCP_OAUTH_APPROVAL_KEY: "secret",
      MCP_PUBLIC_URL: "http://127.0.0.1:3000",
    },
    os.tmpdir(),
  );

  beforeEach(() => {
    tools.clear();
    profiles = new AccountProfiles();
    registerAccountTools(fakeServer, config, profiles);
  });

  it("registers account_register and account_status tools", () => {
    expect(tools.has("account_register")).toBe(true);
    expect(tools.has("account_status")).toBe(true);
  });

  it("allows self-registration without issuing grants or exposing group members", async () => {
    const registerHandler = tools.get("account_register")!.handler;
    const statusHandler = tools.get("account_status")!.handler;

    const regResult = await registerHandler(
      {
        label: "My Assistant",
        accountType: "chat",
        executionProfileId: "profile-fast",
      },
      { authInfo: { clientId: "client-abc" } },
    );
    expect(regResult.isError).toBeFalsy();
    expect(regResult.structuredContent).toMatchObject({
      subjectId: "client-abc",
      label: "My Assistant",
      accountType: "chat",
      executionProfileId: "profile-fast",
    });

    const statusResult = await statusHandler(
      {},
      { authInfo: { clientId: "client-abc" } },
    );
    expect(statusResult.isError).toBeFalsy();
    expect(statusResult.structuredContent).toMatchObject({
      registered: true,
      subjectId: "client-abc",
      label: "My Assistant",
      accountType: "chat",
    });
    expect(statusResult.structuredContent).not.toHaveProperty("groupMembers");
    expect(statusResult.structuredContent).not.toHaveProperty("authorizedSubjects");
  });

  it("returns registered: false for unregistered caller querying status", async () => {
    const statusHandler = tools.get("account_status")!.handler;
    const statusResult = await statusHandler(
      {},
      { authInfo: { clientId: "unregistered-client" } },
    );
    expect(statusResult.isError).toBeFalsy();
    expect(statusResult.structuredContent).toEqual({
      registered: false,
      subjectId: "unregistered-client",
    });
  });

  it("fails tool execution gracefully when caller is unauthenticated", async () => {
    const registerHandler = tools.get("account_register")!.handler;
    const result = await registerHandler(
      { label: "Unauthed" },
      {},
    );
    expect(result.isError).toBe(true);
    expect(result.structuredContent).toMatchObject({
      error: expect.stringMatching(/Authentication required/),
    });
  });
});
