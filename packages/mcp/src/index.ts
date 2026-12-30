/**
 * @quantakrypto/mcp — public API.
 *
 * Exports the transport-agnostic {@link McpServer}, the quantakrypto tool set, and a
 * {@link createQuantakryptoServer} factory that wires them together. Transports
 * (stdio, http) consume the factory; tests drive the server's `handle` method
 * directly.
 */

import { VERSION } from "@quantakrypto/core";

import { McpServer } from "./server.js";
import { quantakryptoTools } from "./tools.js";

export { McpServer } from "./server.js";
export type { McpServerOptions, ServerInfo } from "./server.js";
export { quantakryptoTools, CORE_VERSION } from "./tools.js";
export {
  MCP_PROTOCOL_VERSION,
  JSONRPC_VERSION,
  ErrorCode,
  RpcError,
  textResult,
  errorResult,
} from "./protocol.js";
export type {
  JsonRpcRequest,
  JsonRpcResponse,
  JsonRpcSuccess,
  JsonRpcFailure,
  ToolAnnotations,
  ToolDefinition,
  ToolDescriptor,
  ToolResult,
  Content,
  TextContent,
  JsonSchema,
} from "./protocol.js";

/** The MCP server name advertised to clients. */
export const SERVER_NAME = "quantakrypto";

/** The version reported by the server (kept in sync with @quantakrypto/core). */
export const SERVER_VERSION = VERSION;

export interface CreateServerOptions {
  /** Override the advertised server version (defaults to @quantakrypto/core VERSION). */
  version?: string;
  /** Override or extend the registered tool set (defaults to all quantakrypto tools). */
  tools?: typeof quantakryptoTools;
}

/**
 * Create a fully-wired quantakrypto {@link McpServer} with all tools registered.
 *
 * @example
 * ```ts
 * const server = createQuantakryptoServer();
 * const res = await server.handle({ jsonrpc: "2.0", id: 1, method: "tools/list" });
 * ```
 */
export function createQuantakryptoServer(options: CreateServerOptions = {}): McpServer {
  const server = new McpServer({
    info: {
      name: SERVER_NAME,
      version: options.version ?? SERVER_VERSION,
      websiteUrl: "https://quantakrypto.com/mcp",
    },
    instructions:
      "quantakrypto checks code for quantum-vulnerable cryptography and recommends " +
      "post-quantum migrations. Use tools/list to discover the tools available on this server.",
  });
  for (const tool of options.tools ?? quantakryptoTools) {
    server.registerTool(tool);
  }
  return server;
}
