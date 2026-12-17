import { describe, expect, it } from "vitest";
import { inspectIdentity } from "../src/workspace-identity.js";
const expected = { id: "alpha", device: "mac", root: "/workspace/alpha" };
describe("read-only registry reconciliation", () => {
  it("finds exact identity", () => expect(inspectIdentity(expected, [expected]).kind).toBe("exact"));
  it("distinguishes missing identity", () => expect(inspectIdentity(expected, []).kind).toBe("missing"));
  it("reports an alias without authorizing it", () => {
    const found = inspectIdentity(expected, [{ ...expected, id: "other" }]);
    expect(found.kind).toBe("alias-candidate");
    expect(found).not.toHaveProperty("allow");
  });
  it("does not equate roots across devices", () => {
    expect(inspectIdentity(expected, [{ ...expected, id: "other", device: "win" }]).kind).toBe("missing");
  });
  it("reports an id bound to a different device", () => {
    expect(inspectIdentity(expected, [{ ...expected, device: "win" }]).kind).toBe("conflict");
  });
  it("reports an id bound to a different root", () => {
    expect(inspectIdentity(expected, [{ ...expected, root: "/workspace/beta" }]).kind).toBe("conflict");
  });
  it("refuses to select between duplicate id entries", () => {
    expect(inspectIdentity(expected, [expected, { ...expected, device: "win" }]).kind).toBe("ambiguous");
  });
  it("does not guess normalization or case equivalence", () => {
    expect(inspectIdentity(expected, [{ ...expected, id: "other", root: "/workspace/Alpha" }]).kind).toBe("missing");
  });
});
