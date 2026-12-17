import { describe, expect, it } from "vitest";
import { assertCandidateHttpConfig, assertProductionStartup } from "../src/candidate-guard.js";
import { loadConfig } from "../src/config.js";

const config = loadConfig({ MCP_HOST: "127.0.0.1", MCP_AUTH_TOKEN: "synthetic-test-token" });
describe("development candidate boundary", () => {
  it("accepts the authenticated loopback test harness", () => {
    expect(() => assertCandidateHttpConfig(config)).not.toThrow();
  });
  it.each(["0.0.0.0", "::", "localhost", "192.0.2.1"])("rejects nonliteral-loopback host %s", host => {
    expect(() => assertCandidateHttpConfig({ ...config, host })).toThrow("loopback-only");
  });
  it("rejects disabled authentication and proxy trust", () => {
    expect(() => assertCandidateHttpConfig({ ...config, allowNoAuth: true })).toThrow();
    expect(() => assertCandidateHttpConfig({ ...config, authToken: undefined })).toThrow();
    expect(() => assertCandidateHttpConfig({ ...config, trustProxyHops: 1 })).toThrow();
  });
  it.each(["publicUrl", "oauthIssuerUrl", "oauthResourceUrl"] as const)("rejects remote %s", key => {
    expect(() => assertCandidateHttpConfig({ ...config, [key]: "https://example.com/mcp" })).toThrow();
  });
  it("never permits a standalone production startup", () => {
    expect(assertProductionStartup).toThrow("production startup disabled");
  });
});
