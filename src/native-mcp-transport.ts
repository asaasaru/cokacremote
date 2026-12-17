/** Bind an existing, legitimately connected MCP SDK client; no credential or endpoint management. */
import type { Client } from "@modelcontextprotocol/sdk/client/index.js";
import type { AuthenticatedCall } from "./native-read-client.js";

const permitted = new Set(["execution_preflight", "host_request", "execution_status"]);

/**
 * The SDK connection owner is responsible for authentication and lifecycle.
 * This adapter never serializes a production receipt into a subprocess argv,
 * opens another connection, retries an invocation, or changes authority.
 */
export function bindNativeMcpTransport(client: Pick<Client, "callTool">): AuthenticatedCall {
  return async request => {
    if (!permitted.has(request.name)) throw Error("Unsupported Native transport tool");
    return client.callTool(request);
  };
}
