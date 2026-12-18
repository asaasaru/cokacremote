import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

import type { AppConfig } from "./config.js";
import { registerExecTools } from "./exec-tools.js";
import { FileService } from "./file-service.js";
import { registerFileTools } from "./file-tools.js";
import { ProcessManager } from "./process-manager.js";

export interface McpServices {
  processManager: ProcessManager;
  fileService: FileService;
}

export interface OperationalServerOptions {
  serverVersion?: string;
  instructions?: string;
  requireSubjectScope?: boolean;
  registerAdditionalTools?: (server: McpServer) => void;
}

export function createServices(config: AppConfig): McpServices {
  return {
    processManager: new ProcessManager({
      maxRetainedOutputBytes: config.maxRetainedProcessOutputBytes,
      processRetentionMs: config.processRetentionMs,
      maxProcesses: config.maxProcesses,
      defaultMaxOutputBytes: config.maxOutputBytes,
    }),
    fileService: new FileService({
      defaultCwd: config.defaultCwd,
      maxChunkBytes: config.maxFileChunkBytes,
      maxEditFileBytes: config.maxEditFileBytes,
      maxOutputBytes: config.maxOutputBytes,
      allowedRoots: config.allowedRoots,
    }),
  };
}

export function createMcpServer(
  config: AppConfig,
  services: McpServices,
  operational?: OperationalServerOptions,
): McpServer {
  const defaultInstructions = operational
    ? `This server operates within configured workspace boundaries (${(config.allowedRoots ?? [config.defaultCwd]).join(", ")}) and registered Native/Plugin authorities. Native first for registered projects, Core only within allowed roots. Check applicable rules once. Batch reads, filter on host, use core receipts and execution_wait. Preserve errors and approval scope. Never replay uncertain writes.`
    : "This server is an unrestricted remote development environment. Tools operate directly on the host with the MCP service process's full OS permissions. Use exec_command for shell, build, test, package, Git, service, and log workflows; run_script for complete Bash, Node.js, or Python scripts; and the file tools for direct file operations. Poll long-running commands with read_process or write_stdin.";
  const server = new McpServer(
    {
      name: "cokacremote",
      version: operational?.serverVersion ?? "0.1.0",
    },
    {
      instructions: operational?.instructions ?? defaultInstructions,
      capabilities: { logging: {}, tools: { listChanged: true } },
    },
  );

  registerExecTools(
    server,
    config,
    services.processManager,
    services.fileService,
    operational?.requireSubjectScope ? { requireSubjectScope: true } : undefined,
  );
  registerFileTools(server, config, services.fileService);
  operational?.registerAdditionalTools?.(server);
  return server;
}
