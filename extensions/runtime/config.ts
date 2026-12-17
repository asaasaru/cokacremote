import path from "node:path";
import { loadConfig as loadCoreConfig, type AppConfig as CoreConfig } from "../../src/config.js";

export interface AppConfig extends CoreConfig {
  buzzRegistryFile: string | undefined;
  buzzReceiptsFile: string | undefined;
  buzzAgentWrapper: string | undefined;
  allowedPathRoot?: string | undefined;
  executorUrl?: string | undefined;
  fileServiceSocket?: string | undefined;
  webPlanApprovalScopes?: string[] | undefined;
  approvalStateFile?: string | undefined;
  approvalStateKeyFile?: string | undefined;
  approvalNativeEnabled?: boolean | undefined;
  executionNativeEnabled?: boolean | undefined;
  agentcoreStateFile?: string | undefined;
  executorRegistryFile?: string | undefined;
  universalLedgerFile?: string | undefined;
  executorKey?: string | undefined;
  backendHealthKey?: string | undefined;
  agentcoreDeviceKeyHashes: Record<string, string>;
  agentcoreDeviceStaleMs: number;
  agentcoreJobTtlMs: number;
  agentcoreExecutionTimeoutMs: number;
}

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (value === undefined || value === "") {
    return fallback;
  }
  if (["1", "true", "yes", "on"].includes(value.toLowerCase())) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(value.toLowerCase())) {
    return false;
  }
  throw new Error(`Invalid boolean value: ${value}`);
}

function parseAgentCoreDeviceKeyHashes(value: string | undefined): Record<string, string> {
  if (!value?.trim()) return {};
  let parsed: unknown;
  try { parsed = JSON.parse(value); }
  catch { throw new Error("MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON must be valid JSON"); }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON must be a JSON object");
  }
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length > 32) throw new Error("MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON supports at most 32 devices");
  const result: Record<string, string> = {};
  for (const [deviceId, secret] of entries) {
    if (!/^[A-Za-z0-9._:-]{1,128}$/.test(deviceId) || typeof secret !== "string" || !/^[a-f0-9]{64}$/.test(secret)) {
      throw new Error("MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON entries must map device ids to sha256 hex digests");
    }
    result[deviceId] = secret;
  }
  return result;
}

function parseInteger(
  value: string | undefined,
  fallback: number,
  name: string,
  minimum: number,
  maximum = Number.MAX_SAFE_INTEGER,
): number {
  if (value === undefined || value === "") {
    return fallback;
  }
  const normalized = value.trim();
  const parsed = /^[+-]?\d+$/.test(normalized) ? Number(normalized) : Number.NaN;
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum) {
    const range = maximum === Number.MAX_SAFE_INTEGER
      ? `greater than or equal to ${minimum}`
      : `between ${minimum} and ${maximum}`;
    throw new Error(`${name} must be an integer ${range}`);
  }
  return parsed;
}

export function loadRuntimeConfig(env: NodeJS.ProcessEnv = process.env, processCwd = process.cwd()): AppConfig {
  const buzzRegistryFile = env.MCP_BUZZ_REGISTRY_FILE?.trim()
    ? path.resolve(env.MCP_BUZZ_REGISTRY_FILE.trim())
    : undefined;
  const buzzReceiptsFile = env.MCP_BUZZ_RECEIPTS_FILE?.trim()
    ? path.resolve(env.MCP_BUZZ_RECEIPTS_FILE.trim())
    : undefined;
  const buzzAgentWrapper = env.MCP_BUZZ_AGENT_WRAPPER?.trim()
    ? path.resolve(env.MCP_BUZZ_AGENT_WRAPPER.trim())
    : undefined;
  const buzzConfigured = [buzzRegistryFile, buzzReceiptsFile, buzzAgentWrapper].filter(Boolean).length;
  if (buzzConfigured !== 0 && buzzConfigured !== 3) {
    throw new Error(
      "MCP_BUZZ_REGISTRY_FILE, MCP_BUZZ_RECEIPTS_FILE and MCP_BUZZ_AGENT_WRAPPER must be set together",
    );
  }

  return {
    ...loadCoreConfig(env, processCwd),
    buzzRegistryFile,
    buzzReceiptsFile,
    buzzAgentWrapper,
    approvalNativeEnabled: parseBoolean(env.MCP_APPROVAL_NATIVE, false),
    executionNativeEnabled: parseBoolean(env.MCP_EXECUTION_NATIVE, false),
    agentcoreStateFile: env.MCP_AGENTCORE_STATE_FILE?.trim() ? path.resolve(env.MCP_AGENTCORE_STATE_FILE.trim()) : undefined,
    executorRegistryFile: env.MCP_EXECUTOR_REGISTRY_FILE?.trim()
      ? path.resolve(env.MCP_EXECUTOR_REGISTRY_FILE.trim())
      : env.MCP_AGENTCORE_STATE_FILE?.trim()
        ? `${path.resolve(env.MCP_AGENTCORE_STATE_FILE.trim())}.executors.json`
        : undefined,
    universalLedgerFile: env.MCP_UNIVERSAL_LEDGER_FILE?.trim()
      ? path.resolve(env.MCP_UNIVERSAL_LEDGER_FILE.trim())
      : env.MCP_AGENTCORE_STATE_FILE?.trim()
        ? `${path.resolve(env.MCP_AGENTCORE_STATE_FILE.trim())}.ledger.json`
        : undefined,
    executorKey: env.MCP_EXECUTOR_SHARED_KEY?.trim() || undefined,
    backendHealthKey: env.MCP_BACKEND_HEALTH_KEY?.trim() || undefined,
    agentcoreDeviceKeyHashes: parseAgentCoreDeviceKeyHashes(env.MCP_AGENTCORE_DEVICE_KEY_HASHES_JSON),
    agentcoreDeviceStaleMs: parseInteger(env.MCP_AGENTCORE_DEVICE_STALE_MS, 90_000, "MCP_AGENTCORE_DEVICE_STALE_MS", 5_000, 15 * 60_000),
    agentcoreJobTtlMs: parseInteger(env.MCP_AGENTCORE_JOB_TTL_MS, 15 * 60_000, "MCP_AGENTCORE_JOB_TTL_MS", 30_000, 60 * 60_000),
    agentcoreExecutionTimeoutMs: parseInteger(env.MCP_AGENTCORE_EXECUTION_TIMEOUT_MS, 15 * 60_000, "MCP_AGENTCORE_EXECUTION_TIMEOUT_MS", 30_000, 60 * 60_000),
    approvalStateFile: env.MCP_APPROVAL_STATE_FILE?.trim() ? path.resolve(env.MCP_APPROVAL_STATE_FILE.trim()) : undefined,
    approvalStateKeyFile: env.MCP_APPROVAL_STATE_KEY_FILE?.trim() ? path.resolve(env.MCP_APPROVAL_STATE_KEY_FILE.trim()) : undefined,
    webPlanApprovalScopes: (env.MCP_WEB_PLAN_APPROVAL_SCOPES ?? "").split(",").map(x => x.trim()).filter(x => /^[A-Za-z0-9._-]{1,128}:[A-Za-z0-9._+-]{1,64}$/.test(x)),
  };
}
