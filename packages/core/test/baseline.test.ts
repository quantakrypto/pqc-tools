/**
 * Tests for the canonical baseline module: line-insensitive, snippet-stable
 * fingerprints, baseline build/apply, and load/save round-trips.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";

import {
  fingerprintFinding,
  baselineFromFindings,
  applyBaseline,
  loadBaseline,
  saveBaseline,
  BASELINE_VERSION,
} from "../src/index.js";
import type { Finding } from "../src/index.js";

function finding(over: Partial<Finding> = {}): Finding {
  return {
    ruleId: "node-crypto-ecdh",
    title: "ECDH",
    category: "key-exchange",
    severity: "high",
    confidence: "high",
    algorithm: "ECDH",
    hndl: true,
    message: "ecdh",
    location: { file: "src/a.ts", line: 10, snippet: "const ecdh = crypto.createECDH('p256');" },
    ...over,
  };
}

test("fingerprint is line-insensitive", () => {
  const a = finding({ location: { file: "src/a.ts", line: 10, snippet: "x = createECDH()" } });
  const b = finding({ location: { file: "src/a.ts", line: 999, snippet: "x = createECDH()" } });
  assert.equal(fingerprintFinding(a), fingerprintFinding(b));
});

test("fingerprint normalizes snippet whitespace", () => {
  const a = finding({ location: { file: "src/a.ts", line: 1, snippet: "a   b\tc" } });
  const b = finding({ location: { file: "src/a.ts", line: 1, snippet: "a b c" } });
  assert.equal(fingerprintFinding(a), fingerprintFinding(b));
});

test("fingerprint differs on ruleId / file / snippet", () => {
  const base = finding();
  assert.notEqual(fingerprintFinding(base), fingerprintFinding(finding({ ruleId: "other" })));
  assert.notEqual(
    fingerprintFinding(base),
    fingerprintFinding(
      finding({ location: { file: "src/b.ts", line: 10, snippet: base.location.snippet } }),
    ),
  );
  assert.notEqual(
    fingerprintFinding(base),
    fingerprintFinding(finding({ location: { file: "src/a.ts", line: 10, snippet: "different" } })),
  );
});

test("fingerprint is a full sha256 hex string", () => {
  assert.match(fingerprintFinding(finding()), /^[0-9a-f]{64}$/);
});

test("baselineFromFindings dedupes and sorts", () => {
  const b = baselineFromFindings([finding(), finding(), finding({ ruleId: "x" })]);
  assert.equal(b.version, BASELINE_VERSION);
  assert.equal(b.fingerprints.length, 2);
  assert.deepEqual([...b.fingerprints].sort(), b.fingerprints);
});

test("applyBaseline splits new vs suppressed", () => {
  const known = finding();
  const fresh = finding({
    ruleId: "node-crypto-dh",
    location: { file: "src/a.ts", line: 5, snippet: "dh" },
  });
  const baseline = baselineFromFindings([known]);
  const { newFindings, suppressed } = applyBaseline([known, fresh], baseline);
  assert.equal(suppressed.length, 1);
  assert.equal(suppressed[0].ruleId, "node-crypto-ecdh");
  assert.equal(newFindings.length, 1);
  assert.equal(newFindings[0].ruleId, "node-crypto-dh");
});

test("saveBaseline / loadBaseline round-trip", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-baseline-"));
  try {
    const file = path.join(dir, "baseline.json");
    const saved = await saveBaseline(file, [finding(), finding({ ruleId: "x" })]);
    const text = await readFile(file, "utf8");
    assert.ok(text.endsWith("\n"), "trailing newline written");
    const loaded = await loadBaseline(file);
    assert.deepEqual(loaded, saved);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("loadBaseline tolerates a missing / malformed file", async () => {
  const empty = await loadBaseline(path.join(tmpdir(), "does-not-exist-quantakrypto.json"));
  assert.deepEqual(empty, { version: BASELINE_VERSION, fingerprints: [] });
});

test("v2 persists occurrence counts and only suppresses the accepted number after line shifts", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-baseline-"));
  try {
    const file = path.join(dir, "baseline.json");
    const moved = (line: number) => finding({ location: { ...finding().location, line } });
    const saved = await saveBaseline(file, [moved(3), moved(6)]);
    assert.equal(saved.version, 2);
    assert.deepEqual(saved.counts, { [fingerprintFinding(finding())]: 2 });
    const baseline = await loadBaseline(file);
    const scan = [moved(8), moved(15), moved(18)];
    const expected = { newFindings: [scan[2]], suppressed: scan.slice(0, 2) };
    assert.deepEqual(applyBaseline(scan, baseline), expected);
    assert.deepEqual(applyBaseline(scan, baseline), expected, "no mutation across runs");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("legacy baselines accept one source occurrence and no manifest-wide advisory waivers", () => {
  const source = finding();
  const advisory = finding({
    ruleId: "dep-advisory",
    location: { file: "package-lock.json", line: 1 },
    advisory: { package: "alpha", id: "npm-advisory-1" },
  });
  // V1 identity of dep-advisory on package-lock.json with no snippet.
  const old = "584007072cbc1f819e84fa0a5278d7a71b2f93557c8c735f3aa13e060c4f545b";
  const v1 = { version: 1, fingerprints: [old, fingerprintFinding(source)] };
  assert.deepEqual(applyBaseline([source, source, advisory], v1), {
    newFindings: [source, advisory],
    suppressed: [source],
  });
});

test("invalid counts or unknown versions never authorize suppression", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-baseline-"));
  try {
    const file = path.join(dir, "baseline.json");
    const fp = fingerprintFinding(finding());
    for (const bad of [
      { version: 3 },
      { version: 1, counts: { [fp]: 9 } },
      { version: 2, counts: { [fp]: 1.5 } },
      { version: 2, counts: { other: 4 } },
      { version: 2, counts: null },
    ]) {
      await writeFile(file, JSON.stringify({ fingerprints: [fp], ...bad }));
      assert.deepEqual((await loadBaseline(file)).fingerprints, []);
      await assert.rejects(() => loadBaseline(file, { strict: true }), /counts|version/);
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
