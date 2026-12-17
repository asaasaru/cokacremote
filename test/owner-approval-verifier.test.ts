import { describe, it, expect } from "vitest";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { loadSignedOwnerApprovalEvidence, readOwnerApprovalMountConfig, ownerApprovalSigningBytes, verifyOwnerApproval, type OwnerApprovalRecord,
  type OwnerApprovalLedgerSnapshot, type OwnerApprovalBinding, type TrustedOwnerKey } from "../extensions/runtime/owner-approval-verifier.js";

// Synthetic keys only. No production enrollment, credentials or authority.
const {publicKey, privateKey} = generateKeyPairSync("ed25519");
const now = 1800000000000;
const record: OwnerApprovalRecord = {version:1, approvalId:"12345678-1234-4234-8234-123456789abc",
  ownerKeyId:"synthetic-owner", subjectId:"synthetic-client", targetId:"synthetic-target",
  projectId:"synthetic-project", scopeDigest:"a".repeat(64), actionDigest:"b".repeat(64),
  issuedAt:now-1000, expiresAt:now+1000, maxUses:1};
type Fixture = {record:OwnerApprovalRecord; signature:string; pinnedOwner:TrustedOwnerKey|null;
  expected:OwnerApprovalBinding; ledger:OwnerApprovalLedgerSnapshot|null; now:number};
const fixture = ():Fixture => ({record:{...record}, signature:sign(null,ownerApprovalSigningBytes(record),privateKey).toString("base64url"),
  pinnedOwner:{keyId:record.ownerKeyId,publicKey},expected:{...record},
  ledger:{...record,status:"approved",revoked:false,uses:0},now});
const cases: [string,string,(x:Fixture)=>void][] = [
  ["tampered signature","INVALID_SIGNATURE",x=>{x.signature="A".repeat(86)}],
  ["missing trust anchor","UNTRUSTED_OWNER",x=>{x.pinnedOwner=null}],
  ["wrong key ID","UNTRUSTED_OWNER",x=>{x.pinnedOwner!.keyId="other"}],
  ["untrusted public key","INVALID_SIGNATURE",x=>{x.pinnedOwner!.publicKey=generateKeyPairSync("ed25519").publicKey}],
  ["private key rejected","UNTRUSTED_OWNER",x=>{x.pinnedOwner!.publicKey=privateKey}],
  ["wrong approval ID","BINDING_MISMATCH",x=>{x.expected.approvalId="wrong"}],
  ["cross subject","BINDING_MISMATCH",x=>{x.expected.subjectId="other"}],
  ["wrong target","BINDING_MISMATCH",x=>{x.expected.targetId="other"}],
  ["wrong project","BINDING_MISMATCH",x=>{x.expected.projectId="other"}],
  ["wrong scope","BINDING_MISMATCH",x=>{x.expected.scopeDigest="c".repeat(64)}],
  ["wrong action","BINDING_MISMATCH",x=>{x.expected.actionDigest="d".repeat(64)}],
  ["expired","EXPIRED_OR_NOT_YET_VALID",x=>{x.now=record.expiresAt}],
  ["not yet valid","EXPIRED_OR_NOT_YET_VALID",x=>{x.now=record.issuedAt-1}],
  ["missing ledger","LEDGER_MISMATCH",x=>{x.ledger=null}],
  ["ledger version mismatch","LEDGER_MISMATCH",x=>{Object.assign(x.ledger!,{version:2})}],
  ["changed ledger target","LEDGER_MISMATCH",x=>{x.ledger!.targetId="other"}],
  ["revoked","NOT_ACTIVE",x=>{x.ledger!.revoked=true}],
  ["pending","NOT_ACTIVE",x=>{x.ledger!.status="pending"}],
  ["consumed","CONSUMED_OR_INVALID_COUNTER",x=>{x.ledger!.uses=1}],
  ["negative use count","CONSUMED_OR_INVALID_COUNTER",x=>{x.ledger!.uses=-1}],
  ["tampered record","INVALID_SIGNATURE",x=>{x.record.targetId="other"}],
  ["unknown record field","MALFORMED",x=>{Object.assign(x.record,{untrusted:"text"})}],
];
describe("operator-pinned public evidence reader",()=>{
  function withFixture(run:(dir:string,pin:string,r:OwnerApprovalRecord)=>void) {
    const dir=realpathSync(mkdtempSync(path.join(tmpdir(),"coka-public-evidence-")));
    try {
      const pin=createHash("sha256").update(publicKey.export({type:"spki",format:"der"})).digest("hex");
      const r:OwnerApprovalRecord={...record,ownerKeyId:pin};
      writeFileSync(path.join(dir,"owner-public.pem"),publicKey.export({type:"spki",format:"pem"}),{mode:0o600});
      writeFileSync(path.join(dir,r.approvalId+".json"),JSON.stringify({
        record:r,signature:sign(null,ownerApprovalSigningBytes(r),privateKey).toString("base64url")}),{mode:0o600});
      run(dir,pin,r);
    } finally {rmSync(dir,{recursive:true,force:true});}
  }
  it("loads pinned public key and exact signed record",()=>withFixture((dir,pin,r)=>{
    const e=loadSignedOwnerApprovalEvidence(r.approvalId,dir,pin)!;
    expect(verifyOwnerApproval({...e,expected:r,ledger:{...r,status:"approved",revoked:false,uses:0},now}))
      .toMatchObject({decision:"VERIFIED_FOR_REVIEW",authority:"none"});
  }));
  it("rejects a substituted trust anchor",()=>withFixture((dir,_pin,r)=>{
    expect(()=>loadSignedOwnerApprovalEvidence(r.approvalId,dir,"0".repeat(64))).toThrow("fingerprint mismatch");
  }));
  it("returns no record for a missing exact ID",()=>withFixture((dir,pin)=>{
    expect(loadSignedOwnerApprovalEvidence("00000000-0000-4000-8000-000000000000",dir,pin)).toBeUndefined();
  }));
  it("rejects path traversal and symlink evidence",()=>withFixture((dir,pin,r)=>{
    expect(()=>loadSignedOwnerApprovalEvidence("../owner-public",dir,pin)).toThrow();
    rmSync(path.join(dir,r.approvalId+".json"));
    symlinkSync(path.join(dir,"owner-public.pem"),path.join(dir,r.approvalId+".json"));
    expect(()=>loadSignedOwnerApprovalEvidence(r.approvalId,dir,pin)).toThrow();
  }));
  it("rejects group-writable evidence",()=>withFixture((dir,pin,r)=>{
    chmodSync(path.join(dir,r.approvalId+".json"),0o660);
    expect(()=>loadSignedOwnerApprovalEvidence(r.approvalId,dir,pin)).toThrow("Unsafe owner evidence file");
  }));
  it("activates the mounted directory only after an independently installed public pin",()=>withFixture((dir,pin)=>{
    expect(readOwnerApprovalMountConfig(dir)).toBeUndefined();
    writeFileSync(path.join(dir,"owner-approval-pin.sha256"),pin+"\n",{mode:0o600});
    expect(readOwnerApprovalMountConfig(dir)).toEqual({directory:path.join(dir,"owner-approval-public"),pin});
    writeFileSync(path.join(dir,"owner-approval-pin.sha256"),"invalid");
    expect(()=>readOwnerApprovalMountConfig(dir)).toThrow("Invalid owner public key pin");
  }));
  it("rejects oversized evidence",()=>withFixture((dir,pin,r)=>{
    writeFileSync(path.join(dir,r.approvalId+".json"),"x".repeat(17000));
    expect(()=>loadSignedOwnerApprovalEvidence(r.approvalId,dir,pin)).toThrow();
  }));
});

describe("owner approval evidence only",()=>{
  it("valid signed synthetic record, without authorization or consumption",()=>{
    const x=fixture(); expect(verifyOwnerApproval(x)).toEqual({decision:"VERIFIED_FOR_REVIEW",approvalId:record.approvalId,remainingUses:1,authority:"none"});
    expect(x.ledger!.uses).toBe(0);
  });
  for(const [name,reason,mutate] of cases)it(name,()=>{
    const x=fixture();mutate(x);expect(verifyOwnerApproval(x)).toEqual({decision:"DENY",reason,authority:"none"});
  });
});
