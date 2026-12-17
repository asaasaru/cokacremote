import { createHash, randomBytes, randomUUID } from "node:crypto";
import type { ApprovalBroker } from "./approval-broker.js";

// Enrollment is not a capability grant. Only the existing trusted Telegram
// verifier can confirm a pairing; the originating browser must redeem its
// separate HttpOnly cookie. No pairing receipt is accepted as execution auth.
export const browserPairCookie = "__Host-coka-plan-pair";
export const browserPairTtlMs = 5 * 60_000;
type Pairing = { id: string; expiresAt: number; confirmed: boolean };
const registries = new WeakMap<ApprovalBroker, Map<string, Pairing>>();
const digest = (raw: string) => createHash("sha256").update(raw).digest("hex");
function registry(broker: ApprovalBroker, now: number): Map<string, Pairing> {
  let r = registries.get(broker);
  if (!r) { r = new Map(); registries.set(broker, r); }
  for (const [k,v] of r) if (v.expiresAt <= now) r.delete(k);
  return r;
}
export function startBrowserPairing(broker: ApprovalBroker, now = Date.now()) {
  const r = registry(broker, now);
  if (r.size >= 32) return undefined;
  const raw = randomBytes(32).toString("hex");
  const pair: Pairing = { id: randomUUID(), expiresAt: now + browserPairTtlMs, confirmed: false };
  r.set(digest(raw), pair);
  return { raw, ...pair };
}
export function readBrowserPairing(broker: ApprovalBroker, raw: string | undefined, now = Date.now()): Pairing | undefined {
  if (!raw || !/^[a-f0-9]{64}$/.test(raw)) return undefined;
  const pair = registry(broker, now).get(digest(raw));
  return pair ? { ...pair } : undefined;
}
export function confirmBrowserPairing(
  broker: ApprovalBroker, pairingId: string, verifyHuman: () => boolean, now = Date.now(),
): "confirmed" | "unavailable" | "invalid_otp" {
  const pair = [...registry(broker, now).values()].find(v => v.id === pairingId && !v.confirmed);
  if (!pair) return "unavailable";
  if (!verifyHuman()) return "invalid_otp";
  pair.confirmed = true;
  return "confirmed";
}
export function claimBrowserPairing(broker: ApprovalBroker, raw: string | undefined, now = Date.now()): boolean {
  const pair = readBrowserPairing(broker, raw, now);
  if (!pair?.confirmed || !raw) return false;
  return registry(broker, now).delete(digest(raw));
}
