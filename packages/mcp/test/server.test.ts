/**
 * Protocol-level tests for the MCP server core.
 *
 * These drive {@link McpServer.handle} directly — no process spawning, no I/O —
 * exercising the JSON-RPC dispatch, the MCP handshake, and error handling.
 */

import { test } from "node:test";
import assert from "node:assert/strict";

import { createQuantakryptoServer, SERVER_NAME } from "../src/index.js";
import { MCP_PROTOCOL_VERSION, ErrorCode } from "../src/protocol.js";
import type { JsonRpcSuccess, JsonRpcFailure, ToolDescriptor } from "../src/protocol.js";

/** Assert a response is a success and return it narrowed. */
function expectSuccess(res: unknown): JsonRpcSuccess {
  assert.ok(res && typeof res === "object", "expected a response object");
  assert.ok("result" in (res as object), "expected a success response");
  return res as JsonRpcSuccess;
}

/** Assert a response is a failure and return it narrowed. */
function expectFailure(res: unknown): JsonRpcFailure {
  assert.ok(res && typeof res === "object", "expected a response object");
  assert.ok("error" in (res as object), "expected a failure response");
  return res as JsonRpcFailure;
}

test("initialize returns the expected handshake shape", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(
    await server.handle({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
  );

  assert.equal(res.jsonrpc, "2.0");
  assert.equal(res.id, 1);

  const result = res.result as Record<string, unknown>;
  assert.equal(result.protocolVersion, MCP_PROTOCOL_VERSION);

  const caps = result.capabilities as { tools?: { listChanged?: boolean } };
  assert.deepEqual(caps.tools, { listChanged: false });

  const info = result.serverInfo as { name?: string; version?: string };
  assert.equal(info.name, SERVER_NAME);
  assert.equal(typeof info.version, "string");
  assert.ok((info.version as string).length > 0);
});

test("notifications/initialized produces no response", async () => {
  const server = createQuantakryptoServer();
  // Notification: no id field present → handle() returns null.
  const res = await server.handle({ jsonrpc: "2.0", method: "notifications/initialized" });
  assert.equal(res, null);
  assert.equal(server.isInitialized, true);
});

test("ping responds with an empty result", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(await server.handle({ jsonrpc: "2.0", id: 7, method: "ping" }));
  assert.deepEqual(res.result, {});
});

function checkParameters(schema: unknown, path: string): void {
  assert.ok(schema && typeof schema === "object", path);
  const { properties, items } = schema as { properties?: Record<string, unknown>; items?: unknown };
  for (const [key, value] of Object.entries(properties ?? {})) {
    const field = `${path}.${key}`;
    const description = (value as { description?: string }).description;
    assert.ok(description?.trim(), `${field} needs a description`);
    checkParameters(value, field);
  }
  if (items) checkParameters(items, `${path}[]`);
}

test("tools/list describes the parameters and effects of every built-in tool", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(await server.handle({ jsonrpc: "2.0", id: 2, method: "tools/list" }));

  const { tools } = res.result as { tools: ToolDescriptor[] };
  const names = tools.map((t) => t.name).sort();
  assert.deepEqual(names, [
    "apply_triage",
    "apply_verified_patch",
    "check_dependency",
    "compare_scans",
    "explain_finding",
    "generate_cbom",
    "get_fix_examples",
    "inventory_crypto",
    "list_rules",
    "plan_migration",
    "probe_endpoint",
    "remediate_findings",
    "scan_path",
    "score_delta",
    "suggest_hybrid",
    "triage_findings",
    "verify_fix",
  ]);

  for (const t of tools) {
    assert.match(t.name, /^[a-zA-Z0-9_-]{1,64}$/);
    assert.ok(t.title?.trim() && t.title !== t.name, t.name);
    assert.ok(t.description.trim(), t.name);
    assert.equal(t.inputSchema.type, "object", t.name);
    checkParameters(t.inputSchema, t.name);
    const network = t.name === "probe_endpoint";
    assert.deepEqual(
      t.annotations,
      {
        title: t.title,
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: !network,
        openWorldHint: network,
      },
      t.name,
    );
  }
});

test("custom tools keep their own hints and never expose handler internals or inherit built-in hints", () => {
  const plain = {
    name: "custom",
    description: "Custom tool",
    inputSchema: { type: "object" as const },
  };
  const annotated = {
    ...plain,
    name: "write",
    title: "Save a change",
    annotations: { readOnlyHint: false, destructiveHint: true },
  };
  const tools = [plain, annotated].map((tool) => ({
    ...tool,
    privateData: "internal",
    handler: () => ({ content: [] }),
  }));
  const server = createQuantakryptoServer({ tools });
  assert.deepEqual(server.listTools(), [plain, annotated]);
});

test("unknown method yields JSON-RPC error -32601", async () => {
  const server = createQuantakryptoServer();
  const res = expectFailure(
    await server.handle({ jsonrpc: "2.0", id: 3, method: "does/not/exist" }),
  );
  assert.equal(res.error.code, ErrorCode.MethodNotFound);
  assert.equal(res.error.code, -32601);
  assert.match(res.error.message, /does\/not\/exist/);
});

test("malformed (non-JSON-RPC) request yields InvalidRequest", async () => {
  const server = createQuantakryptoServer();

  // Missing jsonrpc/method entirely.
  const res1 = expectFailure(await server.handle({ foo: "bar" }));
  assert.equal(res1.error.code, ErrorCode.InvalidRequest);
  assert.equal(res1.id, null);

  // Wrong jsonrpc version.
  const res2 = expectFailure(await server.handle({ jsonrpc: "1.0", id: 9, method: "ping" }));
  assert.equal(res2.error.code, ErrorCode.InvalidRequest);

  // Not even an object.
  const res3 = expectFailure(await server.handle("hello"));
  assert.equal(res3.error.code, ErrorCode.InvalidRequest);
});

test("tools/call with a bad tool name yields InvalidParams", async () => {
  const server = createQuantakryptoServer();
  const res = expectFailure(
    await server.handle({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "no_such_tool", arguments: {} },
    }),
  );
  assert.equal(res.error.code, ErrorCode.InvalidParams);
});

test("tools/call missing name yields InvalidParams", async () => {
  const server = createQuantakryptoServer();
  const res = expectFailure(
    await server.handle({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { arguments: {} },
    }),
  );
  assert.equal(res.error.code, ErrorCode.InvalidParams);
});

test("resources/list advertises the rule catalog and migration guide", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(
    await server.handle({ jsonrpc: "2.0", id: 9, method: "resources/list" }),
  );
  const { resources } = res.result as { resources: { uri: string }[] };
  const uris = resources.map((r) => r.uri);
  assert.ok(uris.includes("quantakrypto://rules"));
  assert.ok(uris.includes("quantakrypto://guide/migration"));
});

test("resources/templates/list returns an empty list, not method-not-found", async () => {
  const server = createQuantakryptoServer();
  // We advertise the `resources` capability, so clients call this during
  // discovery; it must succeed (empty) rather than -32601.
  const res = expectSuccess(
    await server.handle({ jsonrpc: "2.0", id: 91, method: "resources/templates/list" }),
  );
  assert.deepEqual(res.result, { resourceTemplates: [] });
});

test("resources/read returns the rule catalog JSON", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(
    await server.handle({
      jsonrpc: "2.0",
      id: 10,
      method: "resources/read",
      params: { uri: "quantakrypto://rules" },
    }),
  );
  const { contents } = res.result as { contents: { mimeType: string; text: string }[] };
  assert.equal(contents[0].mimeType, "application/json");
  const catalog = JSON.parse(contents[0].text) as { id: string }[];
  assert.ok(Array.isArray(catalog) && catalog.length > 0);
});

test("resources/read rejects an unknown uri", async () => {
  const server = createQuantakryptoServer();
  const res = await server.handle({
    jsonrpc: "2.0",
    id: 11,
    method: "resources/read",
    params: { uri: "quantakrypto://nope" },
  });
  assert.ok(res && "error" in (res as object));
});

test("prompts/list + prompts/get materialize the migrate prompt", async () => {
  const server = createQuantakryptoServer();
  const list = expectSuccess(
    await server.handle({ jsonrpc: "2.0", id: 12, method: "prompts/list" }),
  );
  assert.ok(
    (list.result as { prompts: { name: string }[] }).prompts.some((p) => p.name === "migrate"),
  );

  const got = expectSuccess(
    await server.handle({
      jsonrpc: "2.0",
      id: 13,
      method: "prompts/get",
      params: { name: "migrate", arguments: { path: "src" } },
    }),
  );
  const { messages } = got.result as { messages: { content: { text: string } }[] };
  assert.match(messages[0].content.text, /Migrate src/);
  assert.match(messages[0].content.text, /verify_fix/);
});

test("initialize advertises resources + prompts capabilities", async () => {
  const server = createQuantakryptoServer();
  const res = expectSuccess(await server.handle({ jsonrpc: "2.0", id: 14, method: "initialize" }));
  const caps = (res.result as { capabilities: Record<string, unknown> }).capabilities;
  assert.ok(caps.resources);
  assert.ok(caps.prompts);
});
