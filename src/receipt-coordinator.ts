/**
 * In-process execution receipt coordinator. The adapter is server-owned, not
 * a client-supplied callback or authorization token. Not exposed via MCP.
 * Production use requires an authenticated, scoped executor and private DB.
 */
import { inspectReceipt, type RequestIdentity } from "./receipt-state.js";
import { ReceiptStore, type StoredReceipt } from "./receipt-store.js";

export interface ExecutionObservation extends RequestIdentity {
  readonly state: "running" | "succeeded" | "failed" | "uncertain";
}
export interface TrustedExecutionAdapter {
  // Must independently enforce existing identity, scope, revocation and policy.
  authorize(identity: RequestIdentity): Promise<void>;
  // Must independently enforce the same policy at the actual operation.
  execute(identity: RequestIdentity): Promise<ExecutionObservation>;
  // Read the original execution; never submit or retry.
  observe(identity: RequestIdentity): Promise<ExecutionObservation | undefined>;
}

export class ReceiptCoordinator {
  constructor(private readonly store: ReceiptStore, private readonly adapter: TrustedExecutionAdapter) {}
  private async applyObservation(identity: RequestIdentity, receipt: StoredReceipt, observation: ExecutionObservation | undefined): Promise<StoredReceipt> {
    if (observation && inspectReceipt(identity, observation) !== "IDENTITY_MISMATCH"
        && ["running", "succeeded", "failed", "uncertain"].includes(observation.state)) {
      return this.store.transition(identity, receipt.revision, observation.state);
    }
    return this.store.transition(identity, receipt.revision, "uncertain");
  }

  /** Durable acceptance is committed before dispatch. Repeated IDs never execute again. */
  async submit(input: RequestIdentity): Promise<StoredReceipt> {
    const identity = Object.freeze({...input});
    await this.adapter.authorize(identity);
    const accepted = this.store.recordAccepted(identity);
    if (!accepted.inserted) return accepted.receipt;
    const running = this.store.transition(identity, accepted.receipt.revision, "running");
    let observation: ExecutionObservation | undefined;
    try {
      observation = await this.adapter.execute(identity);
    } catch {
      // A transport error is not proof that nothing happened.
      observation = undefined;
    }
    try {
      return await this.applyObservation(identity, running, observation);
    } catch (error) {
      if (!(error instanceof Error) || error.message !== "Receipt revision conflict") throw error;
      const current = this.store.read(identity);
      if (!current) throw error;
      // A read-only observer may have marked the in-flight operation uncertain.
      // Apply a bound terminal observation to the current revision, never replay.
      if (current.state !== "succeeded" && current.state !== "failed"
          && observation && inspectReceipt(identity, observation) !== "IDENTITY_MISMATCH"
          && (observation.state === "succeeded" || observation.state === "failed")) {
        try { return this.store.transition(identity, current.revision, observation.state); }
        catch (conflict) {
          if (!(conflict instanceof Error) || conflict.message !== "Receipt revision conflict") throw conflict;
          return this.store.read(identity) ?? current;
        }
      }
      return current;
    }
  }

  async status(input: RequestIdentity): Promise<StoredReceipt | undefined> {
    const identity = Object.freeze({...input});
    await this.adapter.authorize(identity);
    return this.store.read(identity);
  }

  /** Reconciliation is explicitly read-only at the adapter, including after restart. */
  async reconcile(input: RequestIdentity): Promise<StoredReceipt | undefined> {
    const identity = Object.freeze({...input});
    await this.adapter.authorize(identity);
    const existing = this.store.read(identity);
    if (!existing || existing.state === "succeeded" || existing.state === "failed") return existing;
    let observation: ExecutionObservation | undefined;
    try {
      observation = await this.adapter.observe(identity);
    } catch {
      observation = undefined;
    }
    // A stale concurrent observation must not overwrite a more recent state.
    try {
      return await this.applyObservation(identity, existing, observation);
    } catch (error) {
      if (error instanceof Error && error.message === "Receipt revision conflict") {
        return this.store.read(identity);
      }
      throw error;
    }
  }
}
