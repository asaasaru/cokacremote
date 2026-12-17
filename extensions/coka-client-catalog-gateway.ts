/**
 * Independent Phase-2 STDIO MCP worker for `coka_client_update`.
 * Decouples client catalog inspection/refresh from legacy workmachine (127.0.0.1:3000).
 * Zero core imports; never holds OAuth or deployment secrets.
 */
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import * as z from "zod";

const clientSchema = z.enum(["chatgpt", "codex", "claude", "agy", "gemini", "hermes"]);
const actionSchema = z.enum(["check", "plan", "install", "update", "refresh"]);
const VERSION = "1.2.0";
const URL_PUBLIC = "https://mcp.asarubiya.com/mcp";
const MANUAL = "https://github.com/asaasaru/vic-connector/blob/main/docs/manuals/COKA-%ED%86%B5%ED%95%A9%EC%9A%B4%EC%98%81%EC%A0%95%EB%B3%B8.md";
const INSTALLER = "scripts/coka_client_manager.py";

const COMMANDS: Record<string, string[]> = {
  codex: ["codex", "mcp", "add", "coka", "--url", URL_PUBLIC],
  claude: ["claude", "mcp", "add", "--transport", "http", "--scope", "user", "coka", URL_PUBLIC],
  gemini: ["gemini", "mcp", "add", "--transport", "http", "--scope", "user", "coka", URL_PUBLIC],
};

function parseConnectorRoot(argv: string[]): string | undefined {
  for (let i = 0; i < argv.length - 1; i += 1) {
    if (argv[i] === "--connector-root" && path.isAbsolute(argv[i + 1]!)) {
      return argv[i + 1]!;
    }
  }
  return undefined;
}

async function readExecutionOptionsSummary(connectorRoot?: string) {
  if (!connectorRoot) {
    return { commands: [], managedRoots: [], shortWaitMs: 45_000 };
  }
  try {
    const raw = await readFile(path.join(connectorRoot, "config", "universal", "execution-options.json"), "utf8");
    const parsed = JSON.parse(raw) as {
      commands?: unknown[];
      managedRoots?: unknown[];
      timing?: { shortWaitMs?: number };
    };
    return {
      commands: Array.isArray(parsed.commands) ? parsed.commands : [],
      managedRoots: Array.isArray(parsed.managedRoots) ? parsed.managedRoots : [],
      shortWaitMs: typeof parsed.timing?.shortWaitMs === "number" ? parsed.timing.shortWaitMs : 45_000,
    };
  } catch {
    return { commands: [], managedRoots: [], shortWaitMs: 45_000 };
  }
}

/** Fixed unauthenticated loopback health; never inherit control-plane credentials. */
export async function liveServerIdentity(fetcher: typeof fetch = fetch) {
  try {
    const res = await fetcher("http://127.0.0.1:3010/health", { redirect: "error", signal: AbortSignal.timeout(2500) });
    if (!res.ok) throw new Error("health unavailable");
    const h = await res.json() as {status?:string;engine?:string;buildTag?:string;serverVersion?:string};
    if (h.status !== "ok" || h.engine !== "coka-next" || !h.buildTag ||
        !/^(?:r-[0-9a-f]{16}|coka-next-staged)$/.test(h.buildTag) || !h.serverVersion ||
        !/^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][a-zA-Z0-9.-]+)?$/.test(h.serverVersion))
      throw new Error("unverified server identity");
    return {serverVersion:h.serverVersion,buildTag:h.buildTag,liveIdentityVerified:true};
  } catch {
    return {serverVersion:"unknown",buildTag:"unknown",liveIdentityVerified:false};
  }
}

export function createClientCatalogServer(connectorRoot?: string, fetcher:typeof fetch=fetch): McpServer {
  const server = new McpServer({ name: "coka-client-catalog", version: VERSION });

  server.registerTool(
    "coka_client_update",
    {
      title: "Check, refresh, prepare or apply Coka client updates",
      description:
        "Check package; refresh live catalog/options after upgrades; prepare/install/update registered Native client. Apply opt-in; existing permissions apply.",
      inputSchema: {
        action: actionSchema.describe("Check/plan/refresh RO; refresh live hash/CLI metadata with apply. Install/update: apply=true, connector."),
        client: clientSchema.default("chatgpt").describe("Client to inspect/configure."),
        apply: z.boolean().default(false).describe("Confirm CLI install/update/refresh; not live server."),
        projectId: z.string().max(128).optional().describe("Registered project; CLI apply requires connector."),
        approvalRequestId: z.string().uuid().optional().describe("Human approval for exact Native scope."),
      },
    },
    async ({ action, client, apply }) => {
      const {serverVersion,buildTag,liveIdentityVerified} = await liveServerIdentity(fetcher);

      if (action === "check") {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              decision: "READ_ONLY_UPDATE_CHECK",
              packageVersion: VERSION,
              serverVersion,
              buildTag,
              liveIdentityVerified,
              serverUrl: URL_PUBLIC,
              manifest: "integrations/coka-universal/plugin.json",
              installer: INSTALLER,
              authoritativeManual: MANUAL,
              standaloneWorker: true,
            }),
          }],
        };
      }

      if (action === "plan") {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              decision: "CLIENT_UPDATE_PLAN",
              client,
              packageVersion: VERSION,
              serverVersion,
              buildTag,
              liveIdentityVerified,
              serverUrl: URL_PUBLIC,
              installer: INSTALLER,
              dryRun: ["python3", INSTALLER, "plan", "--client", client],
              applyViaTool: client === "chatgpt" || client === "hermes" ? "MANUAL_CLIENT_SETUP" : "PROJECT_SCOPED_NATIVE",
              command: COMMANDS[client] ?? null,
              standaloneWorker: true,
            }),
          }],
        };
      }

      if (action === "refresh") {
        const opts = await readExecutionOptionsSummary(connectorRoot);
        const catalogHash = createHash("sha256")
          .update(JSON.stringify({ serverVersion, buildTag, commands: opts.commands, managedRoots: opts.managedRoots }))
          .digest("hex")
          .slice(0, 16);
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              decision: "SERVER_CATALOG_REFRESHED",
              client,
              packageVersion: VERSION,
              serverVersion,
              buildTag,
              liveIdentityVerified,
              catalogHash,
              serverUrl: URL_PUBLIC,
              allowedCommandsCount: opts.commands.length,
              managedRootsCount: opts.managedRoots.length,
              shortWaitMs: opts.shortWaitMs,
              refreshedAt: new Date().toISOString(),
              standaloneWorker: true,
              next: client === "chatgpt"
                ? "Server live options verified. In ChatGPT app/connector settings click 'Refresh' to sync cached tool schemas."
                : ["codex", "claude", "gemini"].includes(client)
                  ? `Run: python3 ${INSTALLER} refresh --client ${client} --apply`
                  : "Server live options verified; reconnect or reload your client MCP session if tool schemas were cached.",
            }),
          }],
        };
      }

      if (!apply) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({
              decision: "DRY_RUN",
              client,
              command: COMMANDS[client] ?? null,
              installer: INSTALLER,
              next: "Set apply=true only after checking the registered client and its target account.",
            }),
          }],
        };
      }

      return {
        content: [{
          type: "text",
          text: JSON.stringify({
            decision: "MANUAL_CLIENT_SETUP",
            client,
            command: COMMANDS[client] ?? null,
            installer: INSTALLER,
            next: ["codex", "claude", "gemini"].includes(client)
              ? `Run via host_request or CLI: python3 ${INSTALLER} ${action} --client ${client} --apply`
              : "Inspect client MCP settings and authorize OAuth in that session.",
          }),
        }],
      };
    },
  );

  return server;
}

if (process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href) {
  const root = parseConnectorRoot(process.argv.slice(2));
  const server = createClientCatalogServer(root);
  await server.connect(new StdioServerTransport());
}
