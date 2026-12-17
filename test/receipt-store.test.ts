import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ReceiptStore } from "../src/receipt-store.js";

const identity = { requestId: "synthetic-1", digest: "a".repeat(64), subject: "test-client", device: "test-device" };
let dir: string;
let filename: string;
let store: ReceiptStore;
beforeEach(async () => {
  dir = await mkdtemp(path.join(os.tmpdir(), "coka-receipts-"));
  filename = path.join(dir, "receipts.sqlite");
  store = new ReceiptStore(filename);
});
afterEach(async () => {
  store.close();
  await rm(dir, { recursive: true, force: true });
});
describe("persistent receipt observation prototype", () => {
  it("records once and returns identical receipt on repeat", () => {
    expect(store.read(identity)).toBeUndefined();
    const first = store.recordAccepted(identity);
    expect(first.inserted).toBe(true);
    expect(first.receipt).toMatchObject({ state: "accepted", revision: 1 });
    expect(store.recordAccepted(identity)).toEqual({ inserted: false, receipt: first.receipt });
  });
  it.each(["digest","subject","device"] as const)("rejects conflicting %s", field => {
    store.recordAccepted(identity);
    const wrong = { ...identity, [field]: field === "digest" ? "b".repeat(64) : "different" };
    expect(() => store.recordAccepted(wrong)).toThrow("identity mismatch");
    expect(() => store.read(wrong)).toThrow("identity mismatch");
    expect(() => store.transition(wrong,1,"running")).toThrow("identity mismatch");
  });
  it("survives close/reopen with original receipt identity", () => {
    store.recordAccepted(identity);
    store.transition(identity,1,"running");
    store.transition(identity,2,"uncertain");
    store.close();
    store = new ReceiptStore(filename);
    expect(store.read(identity)).toMatchObject({ state: "uncertain", revision: 3 });
    expect(store.recordAccepted(identity).inserted).toBe(false);
    expect(() => store.transition(identity,3,"accepted")).toThrow("Invalid receipt transition");
    expect(store.transition(identity,3,"succeeded")).toMatchObject({ state: "succeeded", revision: 4 });
  });
  it("prevents stale revisions from updating a receipt across connections", () => {
    const other = new ReceiptStore(filename);
    try {
      store.recordAccepted(identity);
      expect(other.recordAccepted(identity).inserted).toBe(false);
      const old = other.read(identity)!;
      store.transition(identity,1,"running");
      expect(() => other.transition(identity,old.revision,"failed")).toThrow("revision conflict");
      expect(other.read(identity)).toMatchObject({ state: "running", revision: 2 });
    } finally { other.close(); }
  });
  it("keeps terminal receipts immutable and identical transitions idempotent", () => {
    store.recordAccepted(identity);
    const terminal = store.transition(identity,1,"succeeded");
    expect(store.transition(identity,2,"succeeded")).toEqual(terminal);
    expect(() => store.transition(identity,2,"running")).toThrow("Invalid receipt transition");
    expect(() => store.transition(identity,2,"failed")).toThrow("Invalid receipt transition");
    expect(store.read(identity)).toEqual(terminal);
  });
  it("rejects invalid identities, missing records and invalid state", () => {
    expect(() => store.recordAccepted({ ...identity, requestId:"../invalid" })).toThrow("Invalid receipt identity");
    expect(() => store.recordAccepted({ ...identity, digest:"bad" })).toThrow("Invalid receipt identity");
    expect(() => store.transition(identity,1,"running")).toThrow("Original receipt missing");
    store.recordAccepted(identity);
    expect(() => store.transition(identity,0,"running")).toThrow("Invalid expected revision");
    expect(() => store.transition(identity,1,"bad" as never)).toThrow("Invalid receipt state");
    expect(store.read(identity)).toMatchObject({ state:"accepted", revision:1 });
  });
});
