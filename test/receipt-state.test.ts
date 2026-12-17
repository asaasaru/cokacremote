import { describe, expect, it } from "vitest";
import { inspectReceipt, isReceiptTransitionAllowed, type Receipt, type ReceiptState } from "../src/receipt-state.js";
const request = { requestId: "test-1", digest: "a".repeat(64), subject: "synthetic-client", device: "mac" };
const original: Receipt = { ...request, state: "running" };
describe("read-only receipt reconciliation", () => {
  it("does not treat missing receipt as dispatch authority", () => expect(inspectReceipt(request, undefined)).toBe("NO_RECEIPT"));
  it.each(["requestId","digest","subject","device"] as const)("rejects mismatch of %s", key => {
    expect(inspectReceipt(request, { ...original, [key]: "different" })).toBe("IDENTITY_MISMATCH");
  });
  it.each(["accepted","running","uncertain"] as const)("reconciles original %s", state => {
    expect(inspectReceipt(request, { ...original, state })).toBe("RECONCILE_ORIGINAL");
  });
  it.each(["succeeded","failed"] as const)("reviews terminal %s", state => {
    expect(inspectReceipt(request, { ...original, state })).toBe("REVIEW_TERMINAL");
  });
  it("does not reopen terminal receipts or reset uncertain executions", () => {
    for (const state of ["succeeded","failed"] as const) {
      for (const next of ["accepted","running","uncertain"] as const) expect(isReceiptTransitionAllowed(state,next)).toBe(false);
    }
    expect(isReceiptTransitionAllowed("uncertain","accepted")).toBe(false);
    expect(isReceiptTransitionAllowed("uncertain","running")).toBe(true);
  });
  it("supports reconciliation and terminal idempotence", () => {
    const terminal: ReceiptState = "succeeded";
    expect(isReceiptTransitionAllowed("accepted","running")).toBe(true);
    expect(isReceiptTransitionAllowed("running","uncertain")).toBe(true);
    expect(isReceiptTransitionAllowed("uncertain",terminal)).toBe(true);
    expect(isReceiptTransitionAllowed(terminal,terminal)).toBe(true);
    expect(isReceiptTransitionAllowed(terminal,"failed")).toBe(false);
  });
});
