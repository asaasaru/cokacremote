import { describe, it } from "vitest";
import { verifyNativeMcpFixture } from "./native-mcp-transport-check.js";
describe("Native compatibility through the MCP SDK", () => {
  it("connects a real SDK client to a fixed disposable fixture and verifies CAS once", verifyNativeMcpFixture);
});
