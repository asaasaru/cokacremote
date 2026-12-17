import { privateRpc } from './private-rpc.js';
import type { RunScriptRequest, RunScriptResult } from '../../src/script-runner.js';
import type {
  ProcessManagerLike,
  ProcessReadResult,
  ReadProcessRequest,
  StartProcessRequest,
} from "../../src/process-manager.js";

export class ExecutorClient implements ProcessManagerLike {
  readonly #url: string;
  readonly #key: string;

  constructor(url: string, key: string) {
    this.#url = url.replace(/\/+$/, "");
    this.#key = key;
  }

  async #call<T>(operation: string, payload: unknown = {}): Promise<T> {
    if (this.#url.startsWith('unix:')) return privateRpc<T>(this.#url.slice(5), `/${operation}`, {'x-executor-key':this.#key},payload);
    const response = await fetch(`${this.#url}/${operation}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-executor-key": this.#key },
      body: JSON.stringify(payload),
    });
    const body = await response.json() as { result?: T; error?: string };
    if (!response.ok) throw new Error(body.error || `Executor ${operation} failed (${response.status})`);
    return body.result as T;
  }

  runScript(request: RunScriptRequest): Promise<RunScriptResult> { return this.#call('script',request); }

  start(request: StartProcessRequest): Promise<string> {
    return this.#call("start", { ...request, cleanup: undefined });
  }
  read(sessionId: string, request?: ReadProcessRequest): Promise<ProcessReadResult> {
    return this.#call("read", { sessionId, request });
  }
  write(sessionId: string, input: string, closeStdin = false): Promise<void> {
    return this.#call("write", { sessionId, input, closeStdin });
  }
  waitForExit(sessionId: string, waitMs: number): Promise<void> {
    return this.#call("wait", { sessionId, waitMs });
  }
  terminate(sessionId: string, signal?: NodeJS.Signals, graceMs?: number): Promise<ProcessReadResult> {
    return this.#call("terminate", { sessionId, signal, graceMs });
  }
  list(): ReturnType<ProcessManagerLike["list"]> {
    return this.#call("list");
  }
  prune(): Promise<void> {
    return this.#call("prune");
  }
  shutdown(): Promise<void> {
    return this.#call("shutdown");
  }
}
