import { createHash, createPublicKey, verify, type KeyObject } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import path from "node:path";

export interface SignedOwnerApprovalEvidence {
  record: unknown; signature: unknown; pinnedOwner: TrustedOwnerKey;
}

// Opt-in server configuration only. The operator independently pins the SPKI
// fingerprint and mounts this public evidence directory read-only. A requester
// cannot pass a path or a public key to the MCP status tool.
function boundedPublicFile(file: string, limit: number): string {
  const fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = fstatSync(fd);
    const uid = process.getuid?.();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > limit ||
        (stat.mode & 0o022) !== 0 || (uid !== undefined && stat.uid !== 0 && stat.uid !== uid))
      throw new Error("Unsafe owner evidence file");
    const buf = Buffer.alloc(limit + 1);
    let offset = 0;
    while (offset < buf.length) {
      const n = readSync(fd, buf, offset, buf.length - offset, null);
      if (n === 0) break;
      offset += n;
    }
    if (offset > limit) throw new Error("Owner evidence exceeds limit");
    return buf.subarray(0, offset).toString("utf8");
  } finally { closeSync(fd); }
}

// The existing operator-owned principal directory is already mounted read-only.
// An absent pin is not an enrollment. Only the public pin and signed envelope
// files are read; principal policy, secrets and private signing keys are not.
export function readOwnerApprovalMountConfig(directory: string):
    {directory:string;pin:string} | undefined {
  if (!path.isAbsolute(directory) || path.normalize(directory) !== directory ||
      realpathSync(directory) !== directory) throw new Error("Invalid owner config directory");
  const stat = lstatSync(directory);
  const uid = process.getuid?.();
  if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o022) !== 0 ||
      (uid !== undefined && stat.uid !== 0 && stat.uid !== uid))
    throw new Error("Unsafe owner config directory");
  let pin: string;
  try { pin = boundedPublicFile(path.join(directory,"owner-approval-pin.sha256"),128).trim(); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw error; }
  if (!digest.test(pin)) throw new Error("Invalid owner public key pin");
  return {directory:path.join(directory,"owner-approval-public"),pin};
}

export function loadSignedOwnerApprovalEvidence(approvalId: string,
    directory: string, pinnedSpkiSha256: string): SignedOwnerApprovalEvidence | undefined {
  if (!uuid.test(approvalId) || !digest.test(pinnedSpkiSha256) ||
      !path.isAbsolute(directory) || path.normalize(directory) !== directory ||
      realpathSync(directory) !== directory) throw new Error("Invalid owner evidence configuration");
  const stat = lstatSync(directory);
  const uid = process.getuid?.();
  if (!stat.isDirectory() || stat.isSymbolicLink() || (stat.mode & 0o022) !== 0 ||
      (uid !== undefined && stat.uid !== 0 && stat.uid !== uid))
    throw new Error("Unsafe owner evidence directory");
  const pem = boundedPublicFile(path.join(directory, "owner-public.pem"), 4096);
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[\s\S]+\r?\n-----END PUBLIC KEY-----\s*$/.test(pem))
    throw new Error("Public SPKI key required");
  const publicKey = createPublicKey(pem);
  const fingerprint = createHash("sha256").update(publicKey.export({type:"spki",format:"der"})).digest("hex");
  if (publicKey.asymmetricKeyType !== "ed25519" || fingerprint !== pinnedSpkiSha256)
    throw new Error("Owner key fingerprint mismatch");
  let raw: string;
  try { raw = boundedPublicFile(path.join(directory, approvalId + ".json"), 16384); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw error; }
  const value: unknown = JSON.parse(raw);
  if (!value || typeof value !== "object" || Array.isArray(value) ||
      Object.keys(value).sort().join(",") !== "record,signature")
    throw new Error("Malformed signed owner evidence");
  const envelope = value as {record:unknown;signature:unknown};
  return {...envelope, pinnedOwner:{keyId:fingerprint,publicKey}};
}


// Read-only evidence verifier. Never issues a grant, dispatches, or consumes.
// Trust anchor and ledger snapshot must be obtained from independently authenticated
// server-side sources, never supplied by Buzz or by the requesting client.
const fields = ["version", "approvalId", "ownerKeyId", "subjectId", "targetId", "projectId",
  "scopeDigest", "actionDigest", "issuedAt", "expiresAt", "maxUses"] as const;
const bindings = ["approvalId","subjectId","targetId","projectId","scopeDigest","actionDigest"] as const;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const digest = /^[a-f0-9]{64}$/;
export interface OwnerApprovalRecord {
  version: 1; approvalId: string; ownerKeyId: string; subjectId: string; targetId: string;
  projectId: string; scopeDigest: string; actionDigest: string;
  issuedAt: number; expiresAt: number; maxUses: number;
}
export type OwnerApprovalBinding = Pick<OwnerApprovalRecord, typeof bindings[number]>;
export interface OwnerApprovalLedgerSnapshot extends OwnerApprovalRecord {
  status: string; revoked: boolean; uses: number;
}
export interface TrustedOwnerKey {
  keyId: string; publicKey: KeyObject;
}
export type OwnerApprovalEvidence =
  | {decision:"DENY"; reason:string; authority:"none"}
  | {decision:"VERIFIED_FOR_REVIEW"; approvalId:string; remainingUses:number; authority:"none"};
function validRecord(value: unknown): value is OwnerApprovalRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const r = value as Record<string, unknown>;
  if (Object.keys(r).sort().join(",") !== [...fields].sort().join(",")) return false;
  if (r.version !== 1 || typeof r.approvalId !== "string" || !uuid.test(r.approvalId) ||
      typeof r.scopeDigest !== "string" || !digest.test(r.scopeDigest) ||
      typeof r.actionDigest !== "string" || !digest.test(r.actionDigest)) return false;
  if (!["ownerKeyId","subjectId","targetId","projectId"].every(k =>
      typeof r[k] === "string" && (r[k] as string).length > 0 && (r[k] as string).length <= 256)) return false;
  if (!["issuedAt","expiresAt","maxUses"].every(k => Number.isSafeInteger(r[k]))) return false;
  return (r.issuedAt as number) >= 0 && (r.expiresAt as number) > (r.issuedAt as number) &&
    (r.maxUses as number) >= 1;
}
export function ownerApprovalSigningBytes(record: OwnerApprovalRecord): Buffer {
  if (!validRecord(record)) throw new Error("Malformed owner approval record");
  return Buffer.from(JSON.stringify(["coka-owner-approval-v1", ...fields.map(k => record[k])]), "utf8");
}
const deny = (reason: string): OwnerApprovalEvidence => ({decision:"DENY", reason, authority:"none"});
export function verifyOwnerApproval(input: {
  record: unknown; signature: unknown; pinnedOwner?: TrustedOwnerKey | null;
  expected?: OwnerApprovalBinding | null; ledger?: OwnerApprovalLedgerSnapshot | null; now?: number;
}): OwnerApprovalEvidence {
  const {record, signature, pinnedOwner, expected, ledger, now = Date.now()} = input;
  if (!validRecord(record) || !Number.isSafeInteger(now)) return deny("MALFORMED");
  if (!pinnedOwner || pinnedOwner.keyId !== record.ownerKeyId ||
      pinnedOwner.publicKey?.type !== "public" || pinnedOwner.publicKey.asymmetricKeyType !== "ed25519")
    return deny("UNTRUSTED_OWNER");
  if (typeof signature !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature)) return deny("INVALID_SIGNATURE");
  try {
    const sig = Buffer.from(signature, "base64url");
    if (sig.length !== 64 || sig.toString("base64url") !== signature ||
        !verify(null, ownerApprovalSigningBytes(record), pinnedOwner.publicKey, sig)) return deny("INVALID_SIGNATURE");
  } catch { return deny("INVALID_SIGNATURE"); }
  if (!expected || !bindings.every(k => expected[k] === record[k])) return deny("BINDING_MISMATCH");
  if (now < record.issuedAt || now >= record.expiresAt) return deny("EXPIRED_OR_NOT_YET_VALID");
  if (!ledger || !fields.every(k => ledger[k] === record[k])) return deny("LEDGER_MISMATCH");
  if (ledger.status !== "approved" || ledger.revoked !== false) return deny("NOT_ACTIVE");
  if (!Number.isSafeInteger(ledger.uses) || ledger.uses < 0 || ledger.uses >= record.maxUses)
    return deny("CONSUMED_OR_INVALID_COUNTER");
  // The existing broker must independently revalidate and atomically reserve/consume.
  // This result is deliberately not ALLOW, a capability ticket, or an execution proof.
  return {decision:"VERIFIED_FOR_REVIEW", approvalId:record.approvalId,
    remainingUses:record.maxUses-ledger.uses, authority:"none"};
}
