import { startExecutorNetworkBridges } from './executor-network-bridge.js';
import { runScript } from '../../src/script-runner.js';
import { lstat, unlink, chmod } from 'node:fs/promises';
import { timingSafeEqual } from "node:crypto";
import express, { type Request, type Response } from "express";
import { rm } from "node:fs/promises";
import path from "node:path";
import { ProcessManager, type StartProcessRequest } from "../../src/process-manager.js";

const blockedPrefixes = ["MCP_", "RUNNER_", "TUNNEL_"];

export async function startExecutorServer(): Promise<void> {
  const key = process.env.RUNNER_SHARED_KEY;
  if (!key || key.length < 32) throw new Error("RUNNER_SHARED_KEY must contain at least 32 characters");
  const manager = new ProcessManager({
    maxRetainedOutputBytes: 4 * 1024 * 1024,
    processRetentionMs: 60 * 60 * 1000,
    maxProcesses: 128,
    defaultMaxOutputBytes: 1024 * 1024,
    environmentAllowlist: ["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "USER", "SHELL", "MCP_PUBLIC_URL", "HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "NO_PROXY", "no_proxy"],
    blockedEnvironmentPrefixes: blockedPrefixes,
  });
  const bridges = process.env.RUNNER_SOCKET ? await startExecutorNetworkBridges() : undefined;
  const app = express();
  app.use(express.json({ limit: "8mb" }));
  app.get("/health", (_request, response) => response.json({ status: "ok", service: "executor" }));
  app.use((request, response, next) => {
    const supplied = Buffer.from(request.header("x-executor-key") ?? "");
    const expected = Buffer.from(key);
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) {
      response.status(401).json({ error: "Unauthorized" });
      return;
    }
    next();
  });
  const route = (handler: (body: Record<string, any>) => unknown | Promise<unknown>) =>
    async (request: Request, response: Response) => {
      try { response.json({ result: await handler(request.body ?? {}) }); }
      catch (error) { response.status(400).json({ error: error instanceof Error ? error.message : String(error) }); }
    };
  app.post('/script', route((body) => runScript(manager, body as any)));
  app.post("/start", route((body) => {
    const request = body as StartProcessRequest;
    if (request.cleanupPath) {
      const relative = path.relative("/work/sandbox", path.resolve(request.cleanupPath));
      if (!relative.startsWith(".cokacremote-script-") || relative.includes(path.sep)) {
        throw new Error("Invalid script cleanup path");
      }
    }
    const cleanup = request.cleanupPath ? async () => rm(request.cleanupPath!, { recursive: true, force: true }) : undefined;
    return manager.start({ ...request, cleanup, cleanupPath: undefined });
  }));
  app.post("/read", route((body) => manager.read(body.sessionId, body.request)));
  app.post("/write", route((body) => manager.write(body.sessionId, body.input, body.closeStdin)));
  app.post("/wait", route((body) => manager.waitForExit(body.sessionId, body.waitMs)));
  app.post("/terminate", route((body) => manager.terminate(body.sessionId, body.signal, body.graceMs)));
  app.post("/list", route(() => manager.list()));
  app.post("/prune", route(() => manager.prune()));
  app.post("/shutdown", route(() => manager.shutdown()));
  const socketPath = process.env.RUNNER_SOCKET;
  const port = Number(process.env.RUNNER_PORT || 3100);
  if (socketPath) {
    try { const info=await lstat(socketPath); if(!info.isSocket()) throw new Error('Unexpected executor socket path'); await unlink(socketPath); }
    catch(error) { if((error as NodeJS.ErrnoException).code!=='ENOENT') throw error; }
    process.umask(0o077);
  }
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve, reject) => {
    const listening = socketPath ? app.listen(socketPath, () => resolve(listening)) : app.listen(port, "127.0.0.1", () => resolve(listening));
    listening.once("error", reject);
  });
  const stop = async () => {
    await manager.shutdown();
    server.close();
    bridges?.close();
  };
  process.once("SIGTERM", () => void stop());
  process.once("SIGINT", () => void stop());
  console.log(socketPath ? 'isolated executor using private Unix socket' : `isolated executor listening on 127.0.0.1:${port}`);
}

startExecutorServer().catch((error: unknown) => {
  console.error("executor failed to start:", error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
