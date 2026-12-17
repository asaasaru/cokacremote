import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { authenticatedSubject, signLoopbackDelegation, verifyLoopbackDelegation } from "../src/auth.js";
import { FileService } from "../src/file-service.js";
import { ProcessManager } from "../src/process-manager.js";
import { assertPrivateReceiptDbPath, ReceiptStore } from "../src/receipt-store.js";

const tempDirs: string[] = [];
function makeTmp(prefix: string): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("operational authority boundaries", () => {
  it("confines FileService to allowedRoots and blocks symlink escapes and secret files", async () => {
    const root = makeTmp("coka-root-");
    const outside = makeTmp("coka-out-");
    writeFileSync(path.join(outside, "secret.txt"), "top-secret");
    if (process.platform !== "win32") {
      symlinkSync(outside, path.join(root, "escape-link"));
    }
    const fs = new FileService({
      defaultCwd: root,
      maxChunkBytes: 65536,
      maxEditFileBytes: 1024 * 1024,
      maxOutputBytes: 65536,
      allowedRoots: [root],
    });
    await fs.writeFileContent("ok.txt", undefined, "hello", "utf8", "overwrite", true);
    expect((await fs.readFileChunk("ok.txt", undefined, 0, 100, "utf8")).content).toBe("hello");
    expect(() => fs.resolve("../outside.txt")).toThrow(/boundary/i);
    expect(() => fs.resolve("secrets.env")).toThrow(/boundary|secret/i);
    expect(() => fs.resolve(".env.production")).toThrow(/boundary|secret/i);
    expect(() => fs.resolve("id_ed25519")).toThrow(/boundary|secret/i);
    if (process.platform !== "win32") {
      expect(() => fs.resolve("escape-link/secret.txt")).toThrow(/boundary/i);
    }
  });

  it("isolates ProcessManager sessions by ownerSubject", async () => {
    const pm = new ProcessManager({
      maxRetainedOutputBytes: 65536,
      processRetentionMs: 60_000,
      maxProcesses: 10,
      defaultMaxOutputBytes: 65536,
    });
    try {
      const sid = pm.start({
        executable: process.execPath,
        args: ["-e", "console.log('subA')"],
        commandForDisplay: "node -e",
        cwd: os.tmpdir(),
        ownerSubject: "oauth:" + "a".repeat(64),
      });
      await pm.waitForExit(sid, 3000);
      expect((await pm.read(sid, { ownerSubject: "oauth:" + "a".repeat(64) })).stdout).toContain("subA");
      await expect(pm.read(sid, { ownerSubject: "oauth:" + "b".repeat(64) })).rejects.toThrow(/Unknown process session/);
      expect(pm.list("oauth:" + "b".repeat(64))).toHaveLength(0);
    } finally {
      await pm.shutdown();
    }
  });

  it("validates loopback HMAC delegation and rejects forged, expired, or non-loopback callers", () => {
    const key = "0123456789abcdef0123456789abcdef";
    const subject = "oauth:" + "1".repeat(64);
    const now = 1_700_000_000_000;
    const sig = signLoopbackDelegation(key, subject, now, "POST", "/mcp");
    const makeReq = (remoteAddress: string, headers: Record<string, string>) =>
      ({
        socket: { remoteAddress },
        method: "POST",
        path: "/mcp",
        header: (name: string) => headers[name.toLowerCase()],
      }) as unknown as Parameters<typeof verifyLoopbackDelegation>[0];

    const valid = verifyLoopbackDelegation(
      makeReq("127.0.0.1", { "x-coka-delegation-subject": subject, "x-coka-delegation-ts": String(now), "x-coka-delegation-sig": sig }),
      key,
      now + 1000,
    );
    expect(authenticatedSubject({ authInfo: valid })).toBe(subject);
    expect(verifyLoopbackDelegation(
      makeReq("10.0.0.5", { "x-coka-delegation-subject": subject, "x-coka-delegation-ts": String(now), "x-coka-delegation-sig": sig }),
      key,
      now + 1000,
    )).toBeUndefined();
    expect(verifyLoopbackDelegation(
      makeReq("127.0.0.1", { "x-coka-delegation-subject": subject, "x-coka-delegation-ts": String(now), "x-coka-delegation-sig": "f".repeat(64) }),
      key,
      now + 1000,
    )).toBeUndefined();
    expect(verifyLoopbackDelegation(
      makeReq("127.0.0.1", { "x-coka-delegation-subject": subject, "x-coka-delegation-ts": String(now), "x-coka-delegation-sig": sig }),
      key,
      now + 120_000,
    )).toBeUndefined();
  });

  it("enforces private ReceiptStore path outside workspace and isolates subjects", () => {
    const ws = makeTmp("coka-ws-");
    const priv = makeTmp("coka-priv-");
    expect(() => assertPrivateReceiptDbPath(":memory:", [ws])).toThrow(/concrete private/);
    expect(() => assertPrivateReceiptDbPath(path.join(ws, "receipts.sqlite3"), [ws])).toThrow(/outside executable workspace/);
    const dbPath = assertPrivateReceiptDbPath(path.join(priv, "sub", "receipts.sqlite3"), [ws]);
    const store = new ReceiptStore(dbPath);
    try {
      const idA = { requestId: "req-1", digest: "a".repeat(64), subject: "subA", device: "vicMac.local" };
      const providerUuid = "11111111-1111-4111-8111-111111111111";
      store.recordAccepted(idA);
      store.bindProviderReceipt(idA, providerUuid);
      expect(store.readForSubject("req-1", "subA")?.state).toBe("accepted");
      expect(store.providerReceiptForSubject("req-1", "subA")).toBe(providerUuid);
      expect(store.findLocalByProviderReceipt(providerUuid, "subA")?.requestId).toBe("req-1");
      expect(() => store.readForSubject("req-1", "subB")).toThrow(/subject mismatch/);
      expect(() => store.findLocalByProviderReceipt(providerUuid, "subB")).toThrow(/subject mismatch/);
      expect(store.listUnresolved().map((r) => r.requestId)).toEqual(["req-1"]);
    } finally {
      store.close();
    }
  });
});
