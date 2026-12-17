import { randomBytes, randomUUID } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";

import { authenticatedSubject } from "../../src/auth.js";
import type { AppConfig } from "./config.js";
import { TOOL_ANNOTATIONS, toolAuthMetadata } from "../../src/tool-metadata.js";
import { runTool } from "../../src/tool-result.js";

export type AccountType = "chat" | "work" | "codex";

export interface AccountRecord {
  subjectId: string;
  label: string;
  accountType: AccountType;
  executionProfileId?: string;
  groupId: string;
}

export interface LegacyOwnerRecord {
  subjectId: string;
  projectId: string;
  planSha256: string;
}

export interface PersistedAccountState {
  version: 1;
  accounts: Record<string, AccountRecord>;
  legacyOwners: Record<string, LegacyOwnerRecord>;
}

const WORKFLOW_ID_PATTERN = /^wf-[A-Za-z0-9_-]{1,90}$/;
const PLAN_SHA256_PATTERN = /^[0-9a-fA-F]{64}$/;
const FORBIDDEN_PROPERTY_PATTERN = /(?:password|token|cookie|email)/i;
const MAX_PERSISTED_ACCOUNTS = 128;
const MAX_PERSISTED_LEGACY_OWNERS = 1000;
const MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024;

export class AccountProfiles {
  private state: PersistedAccountState;

  constructor(private readonly stateFilePath?: string) {
    this.state = this.loadInitialState();
  }

  private emptyState(): PersistedAccountState {
    return {
      version: 1,
      accounts: Object.create(null),
      legacyOwners: Object.create(null),
    };
  }

  private loadInitialState(): PersistedAccountState {
    if (!this.stateFilePath) {
      return this.emptyState();
    }
    try {
      if (existsSync(path.dirname(this.stateFilePath)) && lstatSync(path.dirname(this.stateFilePath)).isSymbolicLink()) throw new Error("Account directory must not be a symbolic link");
      if (!existsSync(this.stateFilePath)) {
        return this.emptyState();
      }
      const stats = lstatSync(this.stateFilePath);
      if (!stats.isFile() || (stats.mode & 0o077) !== 0 || stats.size > MAX_FILE_SIZE_BYTES) {
        throw new Error(
          `Account profiles state file must not be a symbolic link: ${this.stateFilePath}`,
        );
      }
      const raw = readFileSync(this.stateFilePath, "utf8");
      return this.parseState(raw);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") {
        return this.emptyState();
      }
      throw error;
    }
  }

  private checkForForbiddenProperties(value: unknown): void {
    if (!value || typeof value !== "object") {
      return;
    }
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (FORBIDDEN_PROPERTY_PATTERN.test(key)) {
        throw new Error(
          `Forbidden field detected in account profile data: ${key}`,
        );
      }
      const nested = (value as Record<string, unknown>)[key];
      if (nested && typeof nested === "object") {
        this.checkForForbiddenProperties(nested);
      }
    }
  }

  private validateAccountRecord(record: unknown): AccountRecord {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new Error("Invalid account record format");
    }
    const entry = record as Record<string, unknown>;
    const allowedKeys = new Set([
      "subjectId",
      "label",
      "accountType",
      "executionProfileId",
      "groupId",
    ]);
    for (const key of Object.keys(entry)) {
      if (!allowedKeys.has(key)) {
        throw new Error(`Unexpected field in account record: ${key}`);
      }
    }
    if (
      typeof entry.subjectId !== "string" ||
      !entry.subjectId.trim() ||
      entry.subjectId.length > 256
    ) {
      throw new Error("Invalid subjectId in account record");
    }
    if (typeof entry.label !== "string" || entry.label.length > 256) {
      throw new Error("Invalid label in account record");
    }
    if (
      entry.accountType !== "chat" &&
      entry.accountType !== "work" &&
      entry.accountType !== "codex"
    ) {
      throw new Error("Invalid accountType in account record");
    }
    if (
      entry.executionProfileId !== undefined &&
      (typeof entry.executionProfileId !== "string" ||
        ! /^[A-Za-z0-9_-]{1,64}$/.test(entry.executionProfileId))
    ) {
      throw new Error("Invalid executionProfileId in account record");
    }
    if (
      typeof entry.groupId !== "string" ||
      !entry.groupId.trim() ||
      entry.groupId.length > 128
    ) {
      throw new Error("Invalid groupId in account record");
    }
    return {
      subjectId: entry.subjectId,
      label: entry.label,
      accountType: entry.accountType as AccountType,
      ...(entry.executionProfileId !== undefined
        ? { executionProfileId: entry.executionProfileId }
        : {}),
      groupId: entry.groupId,
    };
  }

  private validateLegacyRecord(
    workflowId: string,
    record: unknown,
  ): LegacyOwnerRecord {
    if (!WORKFLOW_ID_PATTERN.test(workflowId)) {
      throw new Error(`Invalid workflowId pattern in state: ${workflowId}`);
    }
    if (!record || typeof record !== "object" || Array.isArray(record)) {
      throw new Error("Invalid legacy record format");
    }
    const entry = record as Record<string, unknown>;
    const allowedKeys = new Set(["subjectId", "projectId", "planSha256"]);
    for (const key of Object.keys(entry)) {
      if (!allowedKeys.has(key)) {
        throw new Error(`Unexpected field in legacy record: ${key}`);
      }
    }
    if (typeof entry.subjectId !== "string" || !entry.subjectId.trim()) {
      throw new Error("Invalid subjectId in legacy record");
    }
    if (typeof entry.projectId !== "string" || !entry.projectId.trim()) {
      throw new Error("Invalid projectId in legacy record");
    }
    if (
      typeof entry.planSha256 !== "string" ||
      !PLAN_SHA256_PATTERN.test(entry.planSha256)
    ) {
      throw new Error("Invalid planSha256 in legacy record");
    }
    return {
      subjectId: entry.subjectId,
      projectId: entry.projectId,
      planSha256: entry.planSha256.toLowerCase(),
    };
  }

  private parseState(content: string): PersistedAccountState {
    if (Buffer.byteLength(content, "utf8") > MAX_FILE_SIZE_BYTES) {
      throw new Error("Account profiles state file exceeds maximum size");
    }
    const parsed = JSON.parse(content);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid account profiles state: expected object");
    }
    const state = parsed as Record<string, unknown>;
    if (state.version !== 1) {
      throw new Error(`Unsupported state version: ${String(state.version)}`);
    }
    this.checkForForbiddenProperties(state);

    if (
      !state.accounts ||
      typeof state.accounts !== "object" ||
      Array.isArray(state.accounts)
    ) {
      throw new Error("Invalid accounts mapping in state file");
    }
    const rawAccounts = state.accounts as Record<string, unknown>;
    if (Object.keys(rawAccounts).length > MAX_PERSISTED_ACCOUNTS) {
      throw new Error("Accounts mapping exceeds maximum allowed capacity");
    }
    const accounts: Record<string, AccountRecord> = Object.create(null);
    for (const [key, rawAccount] of Object.entries(rawAccounts)) {
      this.checkForForbiddenProperties(rawAccount);
      const validated = this.validateAccountRecord(rawAccount);
      if (validated.subjectId !== key) {
        throw new Error("Account subjectId mismatch with mapping key");
      }
      accounts[key] = validated;
    }

    const legacyOwners: Record<string, LegacyOwnerRecord> = Object.create(null);
    if (state.legacyOwners !== undefined) {
      if (
        typeof state.legacyOwners !== "object" ||
        Array.isArray(state.legacyOwners)
      ) {
        throw new Error("Invalid legacyOwners mapping in state file");
      }
      const rawLegacy = state.legacyOwners as Record<string, unknown>;
      if (Object.keys(rawLegacy).length > MAX_PERSISTED_LEGACY_OWNERS) {
        throw new Error("Legacy owners mapping exceeds maximum allowed capacity");
      }
      for (const [key, rawRecord] of Object.entries(rawLegacy)) {
        this.checkForForbiddenProperties(rawRecord);
        legacyOwners[key] = this.validateLegacyRecord(key, rawRecord);
      }
    }

    return {
      version: 1,
      accounts,
      legacyOwners,
    };
  }

  private save(): void {
    if (!this.stateFilePath) {
      return;
    }
    try {
      if (existsSync(this.stateFilePath)) {
        const stats = lstatSync(this.stateFilePath);
        if (!stats.isFile() || (stats.mode & 0o077) !== 0 || stats.size > MAX_FILE_SIZE_BYTES) {
          throw new Error(
            `Account profiles state file must not be a symbolic link: ${this.stateFilePath}`,
          );
        }
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") {
        throw error;
      }
    }

    const directory = path.dirname(this.stateFilePath);
    if (existsSync(directory) && lstatSync(directory).isSymbolicLink()) throw new Error("Account directory must not be a symbolic link");
    mkdirSync(directory, { recursive: true, mode: 0o700 });

    const temporaryFile = `${this.stateFilePath}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      writeFileSync(
        temporaryFile,
        `${JSON.stringify(this.state, null, 2)}\n`,
        { encoding: "utf8", flag: "wx", mode: 0o600 },
      );
      renameSync(temporaryFile, this.stateFilePath);
    } catch (error) {
      try {
        unlinkSync(temporaryFile);
      } catch {
        // ignore cleanup error
      }
      throw error;
    }
  }

  private mutate<T>(operation: () => T): T {
    const snapshot = JSON.stringify(this.state);
    try {
      const result = operation();
      this.save();
      return result;
    } catch (error) {
      this.state = this.parseState(snapshot);
      throw error;
    }
  }

  register(
    subjectId: string,
    label: string,
    accountType: AccountType = "chat",
    executionProfileId?: string,
  ): AccountRecord {
    if (typeof subjectId !== "string" || !subjectId.trim() || subjectId.length > 256) {
      throw new Error("Invalid subjectId for account registration");
    }
    if (typeof label !== "string" || label.length > 256) {
      throw new Error("Invalid label for account registration");
    }
    if (accountType !== "chat" && accountType !== "work" && accountType !== "codex") {
      throw new Error("Invalid accountType for account registration");
    }
    if (
      executionProfileId !== undefined &&
      (typeof executionProfileId !== "string" || ! /^[A-Za-z0-9_-]{1,64}$/.test(executionProfileId))
    ) {
      throw new Error("Invalid executionProfileId for account registration");
    }

    return this.mutate(() => {
      const trimmedSubject = subjectId.trim();
      if (["__proto__", "constructor", "prototype"].includes(trimmedSubject)) throw new Error("Invalid subjectId");
      if (!Object.hasOwn(this.state.accounts, trimmedSubject) && Object.keys(this.state.accounts).length >= MAX_PERSISTED_ACCOUNTS) throw new Error("Account capacity exceeded");
      const existing = this.state.accounts[trimmedSubject];
      const groupId = existing ? existing.groupId : randomUUID();
      const record: AccountRecord = {
        subjectId: trimmedSubject,
        label,
        accountType,
        ...(executionProfileId !== undefined ? { executionProfileId } : {}),
        groupId,
      };
      this.state.accounts[trimmedSubject] = record;
      return { ...record };
    });
  }

  status(subjectId: string): AccountRecord | undefined {
    const record = this.state.accounts[subjectId];
    return record ? { ...record } : undefined;
  }

  canAccess(caller: string, owner: string): boolean {
    if (!caller || !owner) {
      return false;
    }
    if (caller === owner) {
      return true;
    }
    const callerRecord = this.state.accounts[caller];
    const ownerRecord = this.state.accounts[owner];
    if (!callerRecord || !ownerRecord) {
      return false;
    }
    return Boolean(
      callerRecord.groupId && callerRecord.groupId === ownerRecord.groupId,
    );
  }

  authorizedSubjects(subject: string): string[] {
    if (!subject) {
      return [];
    }
    const record = this.state.accounts[subject];
    if (!record) {
      return [subject];
    }
    const members = Object.values(this.state.accounts)
      .filter((entry) => entry.groupId === record.groupId)
      .map((entry) => entry.subjectId);
    const set = new Set([subject, ...members]);
    return Array.from(set).slice(0, 128);
  }

  link(anchorSubject: string, targetSubject: string): void {
    this.mutate(() => {
      const anchor = this.state.accounts[anchorSubject];
      const target = this.state.accounts[targetSubject];
      if (!anchor) {
        throw new Error(`Anchor subject not registered: ${anchorSubject}`);
      }
      if (!target) {
        throw new Error(`Target subject not registered: ${targetSubject}`);
      }
      target.groupId = anchor.groupId;
    });
  }

  unlink(subject: string): void {
    this.mutate(() => {
      const record = this.state.accounts[subject];
      if (!record) {
        throw new Error(`Subject not registered: ${subject}`);
      }
      record.groupId = randomUUID();
    });
  }

  assignLegacy(
    workflowId: string,
    ownerSubject: string,
    projectId: string,
    planSha256: string,
  ): void {
    if (!WORKFLOW_ID_PATTERN.test(workflowId)) {
      throw new Error(`Invalid workflowId pattern: ${workflowId}`);
    }
    if (!PLAN_SHA256_PATTERN.test(planSha256)) {
      throw new Error("Invalid planSha256: must be 64-character hex");
    }
    if (!projectId || typeof projectId !== "string" || !projectId.trim()) {
      throw new Error("Invalid projectId");
    }

    this.mutate(() => {
      const owner = this.state.accounts[ownerSubject];
      if (!owner) {
        throw new Error(`Owner subject not registered: ${ownerSubject}`);
      }
      if (!Object.hasOwn(this.state.legacyOwners, workflowId) && Object.keys(this.state.legacyOwners).length >= MAX_PERSISTED_LEGACY_OWNERS) throw new Error("Legacy owner capacity exceeded");
      this.state.legacyOwners[workflowId] = {
        subjectId: ownerSubject,
        projectId: projectId.trim(),
        planSha256: planSha256.toLowerCase(),
      };
    });
  }

  legacyOwner(id: string): LegacyOwnerRecord | undefined {
    const record = this.state.legacyOwners[id];
    return record ? { ...record } : undefined;
  }

  inspect(subjectId?: string): {
    accounts: AccountRecord[];
    legacyOwners: Record<string, LegacyOwnerRecord>;
    inspectedSubject?: AccountRecord;
    authorizedSubjects?: string[];
  } {
    if (subjectId) {
      const record = this.status(subjectId);
      return {
        accounts: Object.values(this.state.accounts).map((entry) => ({ ...entry })),
        legacyOwners: { ...this.state.legacyOwners },
        inspectedSubject: record,
        authorizedSubjects: this.authorizedSubjects(subjectId),
      };
    }
    return {
      accounts: Object.values(this.state.accounts).map((entry) => ({ ...entry })),
      legacyOwners: { ...this.state.legacyOwners },
    };
  }
}

export function registerAccountTools(
  server: McpServer,
  config: AppConfig,
  profiles: AccountProfiles,
): void {
  server.registerTool(
    "account_register",
    {
      title: "계정 프로필 등록",
      description: "Register or update caller's account profile",
      annotations: TOOL_ANNOTATIONS.additiveIdempotentClosed,
      _meta: toolAuthMetadata(config),
      inputSchema: {
      label: z
        .string()
        .max(256)
        .describe("Display label for the account profile"),
      accountType: z
        .enum(["chat", "work", "codex"])
        .optional()
        .default("chat")
        .describe("Account type ('chat', 'work', or 'codex')"),
      executionProfileId: z
        .string()
        .regex(/^[A-Za-z0-9_-]{1,64}$/)
        .optional()
        .describe("Execution profile ID"),
      },
    },
    async (args, extra) => {
      return runTool(async () => {
        const subject = authenticatedSubject(extra);
        const account = profiles.register(
          subject,
          args.label,
          args.accountType,
          args.executionProfileId,
        );
        return {
          subjectId: account.subjectId,
          label: account.label,
          accountType: account.accountType,
          ...(account.executionProfileId !== undefined
            ? { executionProfileId: account.executionProfileId }
            : {}),
          groupId: account.groupId,
        };
      });
    },
  );

  server.registerTool(
    "account_status",
    {
      title: "내 계정 프로필 조회",
      description: "Retrieve caller's own account profile status",
      annotations: TOOL_ANNOTATIONS.readOnlyClosed,
      _meta: toolAuthMetadata(config),
      inputSchema: {},
    },
    async (_args, extra) => {
      return runTool(async () => {
        const subject = authenticatedSubject(extra);
        const account = profiles.status(subject);
        if (!account) {
          return {
            registered: false,
            subjectId: subject,
          };
        }
        return {
          registered: true,
          subjectId: account.subjectId,
          label: account.label,
          accountType: account.accountType,
          ...(account.executionProfileId !== undefined
            ? { executionProfileId: account.executionProfileId }
            : {}),
          groupId: account.groupId,
        };
      });
    },
  );
}
