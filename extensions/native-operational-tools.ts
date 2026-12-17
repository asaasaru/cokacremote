/**
 * Independent 10 Native operational MCP tools for Coka Next.
 * Zero direct imports from ../src/; wired at runtime via NativeOperationalBridge.
 */
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as z from "zod";

export interface NativeOperationalBridge {
  preflight(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  hostRequest(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  fileRead(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  fileWriteCas(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  filePatchCas(args: Record<string, unknown>): Promise<Record<string, unknown>>;
  cancel(requestId: string): Promise<Record<string, unknown>>;
  wait(requestId: string, waitMs?: number, responseDetail?: string): Promise<Record<string, unknown>>;
  status(args: { requestId?: string; taskId?: string; responseDetail?: string }): Promise<Record<string, unknown>>;
  result(args: { taskId?: string; requestId?: string; responseDetail?: string }): Promise<Record<string, unknown>>;
  verify(args: {
    taskId: string;
    checkId?: string;
    verificationRequestId?: string;
    requireTestsPassed?: boolean;
  }): Promise<Record<string, unknown>>;
}

const uuidSchema = z.string().uuid();
const approvalRequestIdSchema = uuidSchema.optional();
const responseDetailSchema = z.enum(["core", "full", "compact"]).optional();
const sha256Schema = z.string().regex(/^[a-f0-9]{64}$/);
const idempotencyKeySchema = z.string().min(1).max(128).optional();
const executableSchema = z.string().min(1).max(256);

const stepSchema = z.object({
  op: z.enum(["read", "stat", "list_dir", "mkdir", "copy", "move", "write", "patch", "exec", "trash", "clean_cache"]),
  approvalRequestId: approvalRequestIdSchema,
  path: z.string().min(1).max(2048).optional(),
  offset: z.number().int().nonnegative().optional(),
  maxBytes: z.number().int().min(1).max(131072).optional(),
  depth: z.number().int().min(1).max(3).optional(),
  limit: z.number().int().min(1).max(500).optional(),
  parents: z.boolean().optional(),
  source: z.string().min(1).max(2048).optional(),
  destination: z.string().min(1).max(2048).optional(),
  overwrite: z.boolean().optional(),
  content: z.string().max(262144).optional(),
  expectedSha256: z.union([z.literal("absent"), sha256Schema]).optional(),
  createParents: z.boolean().optional(),
  target: z.string().min(1).max(65536).optional(),
  replacement: z.string().max(131072).optional(),
  replaceAll: z.boolean().optional(),
  executable: executableSchema.optional(),
  args: z.array(z.string().max(20000)).max(64).optional(),
  timeoutSec: z.number().int().min(1).max(3600).optional(),
  cleanup: z.literal("tvauto-tradingview").optional(),
  paths: z.array(z.string().min(1).max(2048)).min(1).max(200).optional(),
}).strict();

const compactRequestSchema = stepSchema.extend({
  op: z.enum(["read", "stat", "list_dir", "mkdir", "copy", "move", "write", "patch", "exec", "trash", "clean_cache", "batch", "pipeline"]),
  items: z.array(z.object({
    op: z.enum(["read", "stat"]),
    path: z.string().min(1).max(2048),
    offset: z.number().int().nonnegative().optional(),
    maxBytes: z.number().int().min(1).max(131072).optional(),
    approvalRequestId: approvalRequestIdSchema,
  }).strict()).min(1).max(16).optional(),
  steps: z.array(stepSchema).min(1).max(16).optional(),
  stopOnError: z.boolean().optional(),
  subroot: z.string().min(1).max(2048).optional(),
}).strict();

function okResult(payload: Record<string, unknown>) {
  return {
    content: [{ type: "text" as const, text: JSON.stringify(payload) }],
    structuredContent: payload,
  };
}

function errResult(error: unknown) {
  const message = error instanceof Error ? error.message : String(error);
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: JSON.stringify({ error: message, automaticReplay: false }) }],
  };
}

async function runTool(fn: () => Promise<Record<string, unknown>>) {
  try {
    return okResult(await fn());
  } catch (error) {
    return errResult(error);
  }
}

export function registerNativeOperationalTools(server: McpServer, bridge: NativeOperationalBridge): void {
  server.registerTool(
    "execution_preflight",
    {
      title: "Inspect permissions, pins, and reusable grants before execution",
      description: "Read-only scope/device/executor/pin/principal and reusable-grant preflight.",
      inputSchema: {
        projectId: z.string().min(1).max(128),
        request: compactRequestSchema.optional(),
        expectedCommand: z.object({ executable: z.string(), args: z.array(z.string()) }).optional(),
        workType: z.string().min(1).max(64).optional(),
        executorId: z.string().min(1).max(64).optional(),
        mode: z.enum(["auto", "cpaa", "rdc", "tvbridge", "local"]).optional(),
        capability: z.string().min(1).max(64).optional(),
        task: z.string().min(1).max(64).optional(),
        path: z.string().min(1).max(2048).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.preflight(args as Record<string, unknown>)),
  );

  server.registerTool(
    "host_request",
    {
      title: "Run a direct host request",
      description: "Native host execution with durable receipt reservation; never replays uncertain mutations.",
      inputSchema: {
        projectId: z.string().min(1).max(128),
        request: compactRequestSchema,
        approvalContext: z.object({ title: z.string().min(1).max(120).optional(), summary: z.string().min(1).max(280).optional() }).optional(),
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    },
    async (args) => runTool(() => bridge.hostRequest(args as Record<string, unknown>)),
  );

  server.registerTool(
    "host_file_read",
    {
      title: "Read a registered host file",
      description: "Read/stat one registered regular file; bounded content, upstream containment.",
      inputSchema: {
        projectId: z.string().min(1).max(128),
        operation: z.enum(["read", "stat"]).default("read"),
        path: z.string().min(1).max(2048),
        offset: z.number().int().nonnegative().optional(),
        maxBytes: z.number().int().min(1).max(131072).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.fileRead(args as Record<string, unknown>)),
  );

  server.registerTool(
    "host_file_write_cas",
    {
      title: "Update one registered host file by compare-and-swap",
      description: "Write one registered file with exact SHA-256/absent CAS and durable receipt reservation.",
      inputSchema: {
        projectId: z.string().min(1).max(128),
        path: z.string().min(1).max(2048),
        content: z.string().max(262144),
        expectedSha256: z.union([z.literal("absent"), sha256Schema]),
        createParents: z.boolean().optional(),
        approvalRequestId: approvalRequestIdSchema,
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.fileWriteCas(args as Record<string, unknown>)),
  );

  server.registerTool(
    "host_file_patch_cas",
    {
      title: "Patch one registered host file by compare-and-swap",
      description: "Atomic exact substring patch on registered file with SHA-256 CAS.",
      inputSchema: {
        projectId: z.string().min(1).max(128),
        path: z.string().min(1).max(2048),
        target: z.string().min(1).max(65536),
        replacement: z.string().max(131072),
        replaceAll: z.boolean().optional(),
        expectedSha256: sha256Schema,
        approvalRequestId: approvalRequestIdSchema,
        idempotencyKey: idempotencyKeySchema,
      },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.filePatchCas(args as Record<string, unknown>)),
  );

  server.registerTool(
    "host_cancel",
    {
      title: "Cancel a native process",
      description: "Cancel owned Native job; worker confirms termination; no retry.",
      inputSchema: { requestId: uuidSchema },
      annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true, openWorldHint: false },
    },
    async ({ requestId }) => runTool(() => bridge.cancel(requestId)),
  );

  server.registerTool(
    "execution_wait",
    {
      title: "Wait for one execution result",
      description: "Wait <=45s for owned execution; never replay uncertain writes.",
      inputSchema: {
        requestId: uuidSchema,
        waitMs: z.number().int().min(0).max(45000).default(45000),
        responseDetail: responseDetailSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async ({ requestId, waitMs, responseDetail }) => runTool(() => bridge.wait(requestId, waitMs, responseDetail)),
  );

  server.registerTool(
    "execution_status",
    {
      title: "Read execution backend status",
      description: "Read verified subject-scoped backend/job/task status.",
      inputSchema: {
        requestId: uuidSchema.optional(),
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional(),
        responseDetail: responseDetailSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.status(args)),
  );

  server.registerTool(
    "execution_result",
    {
      title: "Read execution result",
      description: "Read verified subject-scoped execution result.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/).optional(),
        requestId: uuidSchema.optional(),
        responseDetail: responseDetailSchema,
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.result(args)),
  );

  server.registerTool(
    "execution_verify",
    {
      title: "Verify universal task completion",
      description: "Verify completion gate for owned universal task.",
      inputSchema: {
        taskId: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9_.:-]{1,127}$/),
        checkId: z.string().min(1).max(64).optional(),
        verificationRequestId: uuidSchema.optional(),
        requireTestsPassed: z.boolean().default(true).optional(),
      },
      annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    },
    async (args) => runTool(() => bridge.verify(args)),
  );
}
