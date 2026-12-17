/**
 * Local persistence prototype. Input must come from a trusted adapter.
 * Does not authorize, dispatch, retry, or authenticate an execution.
 * Database must be outside executable project workspaces in production.
 */
import { DatabaseSync } from "node:sqlite";
import { inspectReceipt, isReceiptTransitionAllowed, type Receipt, type ReceiptState, type RequestIdentity } from "./receipt-state.js";

const states = new Set<ReceiptState>(["accepted", "running", "succeeded", "failed", "uncertain"]);
function validateIdentity(value: RequestIdentity): void {
  if (!/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value.requestId)
      || !/^[a-f0-9]{64}$/.test(value.digest)
      || !value.subject || value.subject.length > 256
      || !value.device || value.device.length > 256) {
    throw new Error("Invalid receipt identity");
  }
}
function validateState(value: ReceiptState): void {
  if (!states.has(value)) throw new Error("Invalid receipt state");
}
export interface StoredReceipt extends Receipt {
  readonly revision: number;
}
export class ReceiptStore {
  private readonly db: DatabaseSync;
  constructor(databasePath: string) {
    this.db = new DatabaseSync(databasePath);
    try {
      this.db.exec(`
        PRAGMA busy_timeout = 5000;
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = FULL;
        CREATE TABLE IF NOT EXISTS receipts (
          request_id TEXT PRIMARY KEY,
          digest TEXT NOT NULL,
          subject TEXT NOT NULL,
          device TEXT NOT NULL,
          state TEXT NOT NULL CHECK(state IN ('accepted','running','succeeded','failed','uncertain')),
          revision INTEGER NOT NULL CHECK(revision >= 1)
        ) STRICT;
      `);
    } catch (error) {
      this.db.close();
      throw error;
    }
  }
  private lookup(requestId: string): StoredReceipt | undefined {
    const row = this.db.prepare("SELECT request_id AS requestId,digest,subject,device,state,revision FROM receipts WHERE request_id=?").get(requestId);
    if (!row) return undefined;
    const receipt = { requestId: String(row.requestId), digest: String(row.digest),
      subject: String(row.subject), device: String(row.device), state: row.state as ReceiptState,
      revision: Number(row.revision) };
    validateIdentity(receipt);
    validateState(receipt.state);
    if (!Number.isSafeInteger(receipt.revision) || receipt.revision < 1) throw new Error("Invalid receipt revision");
    return receipt;
  }
  private transaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const result = fn();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }
  /** Record an independently authenticated acceptance observation. Not a grant. */
  recordAccepted(identity: RequestIdentity): { receipt: StoredReceipt; inserted: boolean } {
    validateIdentity(identity);
    return this.transaction(() => {
      const existing = this.lookup(identity.requestId);
      if (existing) {
        if (inspectReceipt(identity, existing) === "IDENTITY_MISMATCH") throw new Error("Receipt identity mismatch");
        return { receipt: existing, inserted: false };
      }
      this.db.prepare("INSERT INTO receipts(request_id,digest,subject,device,state,revision) VALUES (?,?,?,?,?,1)")
        .run(identity.requestId, identity.digest, identity.subject, identity.device, "accepted");
      return { receipt: this.lookup(identity.requestId)!, inserted: true };
    });
  }
  read(identity: RequestIdentity): StoredReceipt | undefined {
    validateIdentity(identity);
    const receipt = this.lookup(identity.requestId);
    if (receipt && inspectReceipt(identity, receipt) === "IDENTITY_MISMATCH") throw new Error("Receipt identity mismatch");
    return receipt;
  }
  /** CAS on the exact receipt revision. Transition evidence must be independently verified. */
  transition(identity: RequestIdentity, expectedRevision: number, state: ReceiptState): StoredReceipt {
    validateIdentity(identity);
    validateState(state);
    if (!Number.isSafeInteger(expectedRevision) || expectedRevision < 1) throw new Error("Invalid expected revision");
    return this.transaction(() => {
      const receipt = this.read(identity);
      if (!receipt) throw new Error("Original receipt missing");
      if (receipt.revision !== expectedRevision) throw new Error("Receipt revision conflict");
      if (!isReceiptTransitionAllowed(receipt.state, state)) throw new Error("Invalid receipt transition");
      if (receipt.state === state) return receipt;
      const result = this.db.prepare("UPDATE receipts SET state=?,revision=revision+1 WHERE request_id=? AND revision=?")
        .run(state, identity.requestId, expectedRevision);
      if (result.changes !== 1) throw new Error("Receipt revision conflict");
      return this.lookup(identity.requestId)!;
    });
  }
  close(): void { this.db.close(); }
}
