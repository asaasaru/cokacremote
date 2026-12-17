/** Pure receipt comparison and recovery contract; does not grant or dispatch work. */
export type ReceiptState = "accepted" | "running" | "succeeded" | "failed" | "uncertain";
export interface RequestIdentity {
  readonly requestId: string;
  readonly digest: string;
  readonly subject: string;
  readonly device: string;
}
export interface Receipt extends RequestIdentity {
  readonly state: ReceiptState;
}
export type ReceiptFinding =
  | "NO_RECEIPT"
  | "IDENTITY_MISMATCH"
  | "RECONCILE_ORIGINAL"
  | "REVIEW_TERMINAL";

export function inspectReceipt(request: RequestIdentity, receipt: Receipt | undefined): ReceiptFinding {
  if (!receipt) return "NO_RECEIPT";
  if (receipt.requestId !== request.requestId || receipt.digest !== request.digest
      || receipt.subject !== request.subject || receipt.device !== request.device) {
    return "IDENTITY_MISMATCH";
  }
  if (receipt.state === "succeeded" || receipt.state === "failed") return "REVIEW_TERMINAL";
  return "RECONCILE_ORIGINAL";
}

export function isReceiptTransitionAllowed(previous: ReceiptState, next: ReceiptState): boolean {
  if (previous === next) return true;
  if (previous === "succeeded" || previous === "failed") return false;
  if (previous === "accepted") return ["running", "succeeded", "failed", "uncertain"].includes(next);
  if (previous === "running") return ["succeeded", "failed", "uncertain"].includes(next);
  // An uncertain execution can only be reconciled against its original identity.
  return previous === "uncertain" && ["running", "succeeded", "failed"].includes(next);
}
