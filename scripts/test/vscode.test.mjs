import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { inspectText, maxFileBytes, assetLabel, problem } from "../../editors/vscode/model.mjs";

test("editor diagnostics honor severity, omit source and use zero-based positions", () => {
  const source = "const test=true;\ncrypto.createECDH('prime256v1'); // SAMPLE_PRIVATE_CONTENT";
  const result = inspectText("a.ts", source, "info");
  assert.ok(result.problems.length);
  assert.equal(result.problems[0].line, 1);
  assert.ok(result.problems[0].column >= 0);
  assert.ok(!JSON.stringify(result.problems).includes("SAMPLE_PRIVATE_CONTENT"));
  assert.ok(
    !problem({
      location: { line: 1, snippet: "sensitive" },
      message: "Guidance",
      severity: "high",
    }).text.includes("sensitive"),
  );
  assert.equal(inspectText("a.ts", source, "critical").problems.length, 0);
  assert.deepEqual(inspectText("a.ts", "const ok=true", "info").problems, []);
  assert.equal(assetLabel({ algorithm: "ML-KEM", parameterSet: "768" }), "ML-KEM-768");
});
test("editor skips binary, minified and over-budget buffers", () => {
  for (const [file, body] of [
    ["a.png", "image"],
    ["a.ts", "a\0b"],
    ["a.js", " ".repeat(maxFileBytes + 1)],
    ["a.min.js", "a"],
  ]) {
    assert.equal(inspectText(file, body, "info"), undefined);
  }
});
test("editor offers manual scans and explicitly requires a trusted workspace", async () => {
  const manifest = JSON.parse(
    await readFile(new URL("../../editors/vscode/package.json", import.meta.url), "utf8"),
  );
  assert.equal(manifest.capabilities.untrustedWorkspaces.supported, false);
  assert.deepEqual(
    manifest.contributes.commands.map((c) => c.command),
    ["qscan.scanFile", "qscan.scanWorkspace", "qscan.inventory", "qscan.clear"],
  );
});

test("inventory labels do not repeat parameters and the offline extension bundles", async () => {
  for (const [algorithm, parameterSet] of [
    ["AES-256", "256"],
    ["SHA-256", "256"],
    ["X25519MLKEM768 (hybrid)", "X25519MLKEM768"],
  ])
    assert.equal(assetLabel({ algorithm, parameterSet }), algorithm);
  await import("../../editors/vscode/build.mjs");
});
