/** Development-only boundary. This is not an OS isolation or authority proof. */
import type { AppConfig } from "./config.js";

function localUrl(value: string | undefined): boolean {
  if (!value) return true;
  try {
    const url = new URL(value);
    return ["http:", "https:"].includes(url.protocol)
      && ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname)
      && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** The integration harness may listen only on a literal loopback address. */
export function assertCandidateHttpConfig(config: AppConfig): void {
  if (!["127.0.0.1", "::1"].includes(config.host)
      || config.allowNoAuth
      || !(config.authToken || config.oauthEnabled)
      || config.trustProxyHops !== 0
      || ![config.publicUrl, config.oauthIssuerUrl, config.oauthResourceUrl].every(localUrl)) {
    throw new Error("Coka Next development candidate requires authenticated loopback-only testing");
  }
}

/** No environment flag or client assertion can promote this candidate. */
export function assertProductionStartup(): never {
  throw new Error("Coka Next production startup disabled: native OS authority boundary not verified");
}
