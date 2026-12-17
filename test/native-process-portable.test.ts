import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ProcessManager } from "../src/process-manager.js";

let manager: ProcessManager;
let cwd: string;
beforeEach(async () => {
  cwd = await mkdtemp(path.join(os.tmpdir(), "coka portable 한글 "));
  manager = new ProcessManager({
    maxRetainedOutputBytes: 1024 * 1024, processRetentionMs: 60_000,
    maxProcesses: 16, defaultMaxOutputBytes: 1024 * 1024,
  });
});
afterEach(async () => {
  await manager.shutdown();
  await rm(cwd, { recursive: true, force: true });
});
function start(code: string, args: string[] = [], timeoutMs?: number): string {
  return manager.start({ executable: process.execPath, args: ["-e", code, "--", ...args],
    commandForDisplay: "synthetic native test", cwd, timeoutMs });
}
describe("cross-platform native process primitives", () => {
  it("preserves cwd and literal arguments, Unicode, and exit code", async () => {
    const id = start("console.log(JSON.stringify({cwd:process.cwd(),args:process.argv.slice(1)}));process.stderr.write('stderr');process.exitCode=7", ["한글 space", "a&b"]);
    await manager.waitForExit(id, 4000);
    const result = await manager.read(id);
    expect(result).toMatchObject({ running: false, exitCode: 7, stderr: "stderr" });
    const output = JSON.parse(result.stdout);
    expect(path.basename(output.cwd)).toBe(path.basename(cwd));
    expect(output.args).toEqual(["한글 space", "a&b"]);
  });
  it("streams stdin and completes without a shell", async () => {
    const id = start("process.stdin.pipe(process.stdout)");
    await manager.write(id, "한글\n", true);
    await manager.waitForExit(id, 4000);
    expect(await manager.read(id)).toMatchObject({ running: false, exitCode: 0, stdout: "한글\n" });
  });
  it("times out a direct child", async () => {
    const id = start("setInterval(()=>{},1000)", [], 150);
    await manager.waitForExit(id, 4000);
    expect(await manager.read(id)).toMatchObject({ running: false, timedOut: true });
  });
  it("terminates an owned direct child and reports terminal state", async () => {
    const id = start("setInterval(()=>{},1000)");
    expect(manager.list()).toEqual(expect.arrayContaining([expect.objectContaining({sessionId:id,running:true})]));
    await manager.terminate(id,"SIGTERM",300);
    await manager.waitForExit(id,4000);
    const result = await manager.read(id);
    expect(result.running).toBe(false);
    expect(result.exitCode != null || result.signal != null).toBe(true);
  });
});
