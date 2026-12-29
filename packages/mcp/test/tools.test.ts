/**
 * Tool-level tests, driven through {@link McpServer.handle} via `tools/call`.
 *
 * These exercise the real `@quantakrypto/core` pipeline through the MCP envelope:
 *   - tool handlers never crash the server (no protocol error escapes);
 *   - every result is a well-formed { content: [...], isError? } object;
 *   - scan_path / explain_finding return real scan summaries and remediation;
 *   - suggest_hybrid always returns actionable text via its static fallback.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import process from "node:process";
import { mkdtempSync, writeFileSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { createQuantakryptoServer } from "../src/index.js";
import type { JsonRpcSuccess, ToolContext } from "../src/protocol.js";

interface ToolCallResult {
  content: Array<{ type: string; text: string }>;
  isError?: boolean;
}

/** Run `fn` with `vars` applied to process.env, restoring the prior values. */
async function withEnv(
  vars: Record<string, string | undefined>,
  fn: () => Promise<void>,
): Promise<void> {
  const prev: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(vars)) {
    prev[k] = process.env[k];
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    await fn();
  } finally {
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
}

/** Call a tool and return its (validated) ToolResult. */
async function callTool(
  name: string,
  args: Record<string, unknown>,
  context?: ToolContext,
): Promise<ToolCallResult> {
  const server = createQuantakryptoServer();
  const res = await server.handle(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name, arguments: args },
    },
    context,
  );

  assert.ok(
    res && "result" in (res as object),
    `tools/call ${name} should succeed at protocol level`,
  );
  const result = (res as JsonRpcSuccess).result as ToolCallResult;

  // Envelope invariants every tool must satisfy.
  assert.ok(Array.isArray(result.content), "content must be an array");
  assert.ok(result.content.length > 0, "content must be non-empty");
  for (const c of result.content) {
    assert.equal(c.type, "text");
    assert.equal(typeof c.text, "string");
  }
  return result;
}

test("suggest_hybrid (algorithm) returns PQC guidance content", async () => {
  const result = await callTool("suggest_hybrid", { algorithm: "RSA" });
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /RSA/);
  assert.match(text, /ML-KEM|ML-DSA|hybrid/i);
});

test("suggest_hybrid (context) infers a family and recommends a migration", async () => {
  const result = await callTool("suggest_hybrid", {
    context: "we use ECDH for our TLS key exchange",
  });
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /ECDH/);
  assert.match(text, /X25519MLKEM768|ML-KEM|hybrid/i);
});

test("suggest_hybrid tier=category-5 surfaces the CNSA 2.0 parameter sets", async () => {
  const result = await callTool("suggest_hybrid", { algorithm: "ECDH", tier: "category-5" });
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /category-5/);
  assert.match(text, /ML-KEM-1024/);
  // CNSA 2.0 must steer a KEM family to SecP384r1MLKEM1024, not the sub-CNSA X25519MLKEM768.
  assert.match(text, /SecP384r1MLKEM1024/);
});

test("suggest_hybrid with no args returns an error result", async () => {
  const result = await callTool("suggest_hybrid", {});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /requires/i);
});

test("explain_finding by ruleId returns a structured explanation", async () => {
  const result = await callTool("explain_finding", { ruleId: "rsa-keygen" });
  // Detector catalog may be empty in the stub; either way we get readable text,
  // and resolving only a ruleId never depends on remediationFor (no throw path).
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /rsa-keygen/);
});

test("explain_finding resolves a library rule to its detector + remediation", async () => {
  // P0-5: a real crypto-libs finding (forge-rsa-keygen) must resolve to the
  // crypto-libs detector and surface RSA remediation — the old prefix match
  // returned "no matching detector" here.
  const result = await callTool("explain_finding", { ruleId: "forge-rsa-keygen" });
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /forge-rsa-keygen/);
  assert.match(text, /crypto-libs/);
  assert.doesNotMatch(text, /No matching detector/i);
  // The rule carries RSA, so remediation is surfaced without an explicit algorithm.
  assert.match(text, /RSA/);
  assert.match(text, /ML-KEM|ML-DSA|recommendation/i);
});

test("explain_finding resolves elliptic-ec and node-rsa library rules", async () => {
  for (const ruleId of ["elliptic-ec", "node-rsa"]) {
    const result = await callTool("explain_finding", { ruleId });
    assert.notEqual(result.isError, true, `${ruleId} should not error`);
    const text = result.content.map((c) => c.text).join("\n");
    assert.match(text, new RegExp(ruleId), `${ruleId} echoed`);
    assert.match(text, /crypto-libs/, `${ruleId} resolves to crypto-libs`);
    assert.doesNotMatch(text, /No matching detector/i);
  }
});

test("explain_finding resolves a pem-* rule to the pem-material detector", async () => {
  const result = await callTool("explain_finding", { ruleId: "pem-ec-private-key" });
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /pem-material/);
  assert.doesNotMatch(text, /No matching detector/i);
});

test("explain_finding with neither ruleId nor algorithm errors", async () => {
  const result = await callTool("explain_finding", {});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /requires at least one/i);
});

test("explain_finding by algorithm returns real PQC remediation", async () => {
  const result = await callTool("explain_finding", { algorithm: "ECDSA" });
  assert.notEqual(result.isError, true, "core resolves ECDSA remediation, no error");
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /ECDSA/, "the algorithm is echoed");
  assert.match(text, /Shor|quantum|ML-DSA|migrat/i, "explains the quantum risk / migration target");
});

test("list_rules returns a catalog (possibly empty) as valid content", async () => {
  const result = await callTool("list_rules", {});
  assert.notEqual(result.isError, true);
  const text = result.content.map((c) => c.text).join("\n");
  assert.match(text, /detector|catalog|empty/i);
});

test("scan_path requires a path argument", async () => {
  const result = await callTool("scan_path", {});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /path/i);
});

test("scan_path returns a real scan summary for a fixture with classical crypto", async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "qk-mcp-scan-")));
  try {
    writeFileSync(
      join(root, "keys.ts"),
      "import { generateKeyPairSync } from 'node:crypto';\n" +
        "export const k = () => generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    );
    await withEnv({ QUANTAKRYPTO_MCP_ROOT: root }, async () => {
      const result = await callTool("scan_path", { path: "keys.ts" });
      assert.notEqual(result.isError, true, "a real scan succeeds, no stub error");
      const text = result.content.map((c) => c.text).join("\n");
      assert.match(text, /Files scanned:\s*1/, "reports the single file scanned");
      assert.match(text, /Findings:\s*[1-9]/, "reports the RSA finding");
    });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("inventory_crypto requires a path argument", async () => {
  const result = await callTool("inventory_crypto", {});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /path/i);
});

test("generate_cbom requires a path argument", async () => {
  const result = await callTool("generate_cbom", {});
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /path/i);
});

/* --------------------- probe_endpoint (networked tool) -------------------- */

test("probe_endpoint refuses when i_own_this is not true (no network)", async () => {
  const result = await callTool("probe_endpoint", { target: "example.com", i_own_this: false });
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /i_own_this|attest|authorized/i);
});

test("probe_endpoint refuses a CIDR range even with attestation (no network)", async () => {
  const result = await callTool("probe_endpoint", { target: "10.0.0.0/24", i_own_this: true });
  assert.equal(result.isError, true);
  assert.match(result.content[0].text, /CIDR|range|one host at a time/i);
});

/* ------------------------- FS confinement (P0) ---------------------------- */

test("scan_path rejects an out-of-root absolute path (no arbitrary read)", async () => {
  // With the default root = cwd (packages/mcp), /etc/passwd is outside the
  // allow-list and must be refused BEFORE scan() ever touches the filesystem.
  await withEnv({ QUANTAKRYPTO_MCP_ROOT: undefined }, async () => {
    const result = await callTool("scan_path", { path: "/etc/passwd" });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /rejected|outside the configured scan root|allow-list/i);
    // The rejection must not leak the literal target path.
    assert.doesNotMatch(result.content[0].text, /\/etc\/passwd/);
  });
});

test("scan_path rejects a `..` traversal escaping the root", async () => {
  await withEnv({ QUANTAKRYPTO_MCP_ROOT: process.cwd() }, async () => {
    const result = await callTool("scan_path", { path: "../../../../etc/passwd" });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /rejected|outside the configured scan root/i);
  });
});

test("inventory_crypto and generate_cbom enforce the same confinement", async () => {
  await withEnv({ QUANTAKRYPTO_MCP_ROOT: process.cwd() }, async () => {
    for (const tool of ["inventory_crypto", "generate_cbom"]) {
      const result = await callTool(tool, { path: "/etc/shadow" });
      assert.equal(result.isError, true, `${tool} must reject out-of-root`);
      assert.match(result.content[0].text, /rejected|outside the configured scan root/i);
    }
  });
});

/**
 * Run `fn` with a throwaway temp directory as the MCP FS root, seeded with
 * `files`. CWD-independent, so these pass both per-workspace and in the
 * combined coverage run (which executes from the repo root).
 */
async function withFixtureRoot(
  files: Record<string, string>,
  extraEnv: Record<string, string | undefined>,
  fn: (root: string) => Promise<void>,
): Promise<void> {
  const root = realpathSync(mkdtempSync(join(tmpdir(), "qk-mcp-fix-")));
  for (const [name, content] of Object.entries(files)) writeFileSync(join(root, name), content);
  try {
    await withEnv({ QUANTAKRYPTO_MCP_ROOT: root, ...extraEnv }, () => fn(root));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

test("scan_path allows an in-root path and returns a summary", async () => {
  await withFixtureRoot(
    { "a.ts": "const k = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });\n" },
    {},
    async (root) => {
      const result = await callTool("scan_path", { path: root });
      assert.notEqual(result.isError, true);
      const text = result.content.map((c) => c.text).join("\n");
      assert.match(text, /scan of|Files scanned/i);
    },
  );
});

/* ----------------------- work budget + abort (P0) ------------------------- */

test("scan_path surfaces a budget overflow as an error, not a hang", async () => {
  // Three files with a maxFiles budget of 1 makes core throw BudgetExceededError
  // mid-walk, which the tool maps to a readable isError result, not a hang.
  await withFixtureRoot(
    { "a.ts": "// one\n", "b.ts": "// two\n", "c.ts": "// three\n" },
    { QUANTAKRYPTO_MCP_MAX_FILES: "1" },
    async (root) => {
      const result = await callTool("scan_path", { path: root });
      assert.equal(result.isError, true);
      assert.match(result.content[0].text, /budget exceeded/i);
    },
  );
});

test("scan_path aborts the scan when the request signal fires", async () => {
  // A pre-aborted signal (as the HTTP timeout would set) makes core throw
  // AbortError; the tool maps it to a clean, generic error result — no hang.
  await withFixtureRoot({ "a.ts": "// one\n" }, {}, async (root) => {
    const result = await callTool("scan_path", { path: root }, { signal: AbortSignal.abort() });
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /aborted|timed out/i);
  });
});

/* --------------------------- error sanitization --------------------------- */

test("describeError sanitizes an arbitrary error but preserves intentional ones", async () => {
  const { __test } = await import("../src/tools.js");
  // A raw I/O-style error message (with a host path) is replaced generically.
  const leaky = __test.describeError(
    "scan",
    new Error("ENOENT: no such file or directory, open '/etc/shadow'"),
  );
  assert.doesNotMatch(leaky, /\/etc\/shadow/);
  assert.match(leaky, /internal error occurred/i);
});

test("incomplete probe text and JSON agree on unknown readiness", async () => {
  const { __test } = await import("../src/tools.js");
  const { buildInventory } = await import("@quantakrypto/core");
  const result = __test.formatProbeResult({
    reports: [],
    inventory: buildInventory([]),
    findings: [],
    probeComplete: false,
  });
  assert.doesNotMatch(result.content[0].text, /100\/100/);
  const json = JSON.parse(result.content[1].text);
  assert.equal(json.probeComplete, false);
  assert.equal(json.inventory.readinessScore, null);
  assert.equal(json.inventory.readinessStatus, "unknown");
});

test("MCP retains inventoried assets and drops sensitive source", async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "qk-mcp-inventory-")));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const marker = "AGE-SECRET-KEY-1" + "SYNTHETIC".repeat(6);
  writeFileSync(join(dir, "app.js"), 'const cipher = "AES-256";\n');
  writeFileSync(join(dir, "keys.txt"), marker);
  await withEnv({ QUANTAKRYPTO_MCP_ROOT: dir }, async () => {
    const scan = await callTool("scan_path", { path: dir, format: "json" });
    const inv = await callTool("inventory_crypto", { path: dir });
    assert.ok(!JSON.stringify([scan, inv]).includes(marker));
    const json = JSON.parse(inv.content[1].text);
    assert.ok(json.assets.some((a: { algorithm: string }) => a.algorithm === "AES-256"));
    assert.deepEqual(json, JSON.parse(scan.content[0].text).inventory);
  });
});
