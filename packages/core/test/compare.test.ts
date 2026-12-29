import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  buildInventory,
  compareScans,
  formatScanComparison,
  scan,
  scanParallel,
  toJson,
} from "../src/index.js";
import type { Finding, ScanResult, Severity } from "../src/index.js";
import { scanScope } from "../src/scope.js";

function item(severity: Severity, line: number, snippet = "sensitive example"): Finding {
  return {
    ruleId: "sample",
    title: "sample",
    message: "internal text",
    category: "signature",
    severity,
    confidence: "high",
    hndl: true,
    location: { file: "a.ts", line, snippet },
  };
}
function report(...findings: Finding[]): ScanResult {
  return {
    root: ".",
    toolVersion: "v1",
    startedAt: "",
    finishedAt: "",
    filesScanned: 2,
    analyzedFiles: 2,
    diagnostics: { unreadable: 0, skippedMinified: 0 },
    scope: scanScope({ root: "." }),
    findings,
    inventory: buildInventory(findings),
  };
}

test("line moves and repeated fingerprints match independently in native and redacted reports", () => {
  const before = report(item("high", 1), item("low", 3), item("medium", 4, "other"));
  const after = report(item("low", 4), item("critical", 6), item("critical", 7));
  const d = compareScans(toJson(before, { redactSnippets: true }), after);
  assert.deepEqual(d, compareScans(before, toJson(after, { redactSnippets: true })));
  assert.equal(d.comparable, true);
  assert.deepEqual(
    d.introduced.map((f) => f.line),
    [7],
  );
  assert.deepEqual(
    d.resolved.map((f) => f.line),
    [4],
  );
  assert.equal(d.persisting.length, 2);
  assert.equal(d.severityChanges.length, 1);
  assert.equal(d.severityChanges[0].before.severity, "high");
  assert.equal(d.severityChanges[0].after.severity, "critical");
  assert.equal(d.bySeverity.critical.delta, 2);
  assert.equal(d.hndl.delta, 0);
  assert.doesNotMatch(
    JSON.stringify(d) + formatScanComparison(d),
    /sensitive example|internal text/,
  );
  const dup = compareScans(report(item("high", 1), item("high", 2)), report(item("high", 3)));
  assert.equal(dup.persisting.length, 1);
  assert.equal(dup.resolved.length, 1);
  assert.equal(dup.introduced.length, 0);
});

test("inventory changes include independent assets and keep parameter sets distinct", () => {
  const asset = (parameterSet: string, count: number) => ({
    algorithm: "ML-KEM",
    parameterSet,
    kind: "kem" as const,
    posture: "quantum-safe" as const,
    count,
    locations: [],
  });
  const before = report();
  const after = report();
  before.inventory.assets = [asset("768", 2), asset("768", 1), asset("512", 4)];
  after.inventory.assets = [asset("768", 1), asset("1024", 2)];
  const d = compareScans(before, toJson(after));
  assert.deepEqual(
    d.assets.map((a) => [a.parameterSet, a.delta]),
    [
      ["768", -2],
      ["512", -4],
      ["1024", 2],
    ],
  );
  assert.equal(d.score.delta, 0);
  assert.equal(d.introduced.length, 0);
});

test("partial, changed, suppressed and unknown scope cannot confirm introductions or resolutions", () => {
  const before = report(item("high", 2));
  const after = report(item("low", 3, "changed"));
  for (const changes of [
    { scope: undefined },
    { root: "other" },
    { toolVersion: "v2" },
    { analyzedFiles: 0 },
    { filesScanned: 1, analyzedFiles: 1 },
    { diagnostics: { unreadable: 1, skippedMinified: 0 } },
    { diagnostics: { unreadable: 0, skippedMinified: 1 } },
    { coverage: { status: "partial" } },
    { coverage: { status: "empty" } },
    ...[
      { selection: "files" },
      { audit: true },
      { auditIncomplete: true },
      { baseline: true },
      { settings: "b".repeat(64) },
    ].map((options) => ({ scope: { ...after.scope, ...options } })),
  ]) {
    const d = compareScans(before, { ...after, ...changes });
    assert.equal(d.comparable, false, JSON.stringify(changes));
    assert.ok(d.warnings.length > 0);
    assert.equal(d.introduced.length + d.resolved.length, 0);
    assert.equal(d.onlyBefore.length, 1);
    assert.equal(d.onlyAfter.length, 1);
    assert.doesNotMatch(formatScanComparison(d), /Resolved|Introduced/);
  }
  assert.equal(compareScans({ ...before, scope: undefined }, after).comparable, false);
});

test("rejects non-scan, malformed and null-score reports", () => {
  const current = report();
  for (const bad of [
    null,
    [],
    { fingerprints: [] },
    { ...current, findings: [{}] },
    { ...current, findings: [{ ...item("high", 1), fingerprint: "bad" }] },
    { ...current, inventory: { ...current.inventory, readinessScore: null } },
    { ...current, inventory: { ...current.inventory, assets: [{ count: -1 }] } },
  ]) {
    assert.throws(() => compareScans(current, bad), TypeError);
  }
});

test("scope is stable for serial and parallel scans and distinguishes settings and file lists", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "compare-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const file of ["a.ts", "b.ts"]) await writeFile(join(root, file), "const x = 1;\n");
  const original = await scan({ root, exclude: ["src", "lib"] });
  const parallel = await scanParallel({
    root,
    exclude: ["lib", "src"],
    parallelThresholdBytes: 0,
    parallelFileThreshold: 0,
    concurrency: 2,
  });
  assert.deepEqual(original.scope, parallel.scope);
  assert.equal(compareScans(original, parallel).comparable, true);
  for (const options of [
    { source: false },
    { disabledRules: ["sample"] },
    { noDefaultIgnores: true },
    { scanMinified: true },
    { include: ["a"] },
    { maxFileSize: 32 },
  ]) {
    assert.notEqual(
      original.scope?.settings,
      scanScope({ root, exclude: ["src", "lib"], ...options }).settings,
    );
  }
  const incremental = await scan({ root, files: ["a.ts"] });
  assert.equal(incremental.scope?.selection, "files");
  assert.equal(compareScans(incremental, incremental).comparable, false);
});
