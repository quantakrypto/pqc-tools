import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, symlink, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  scan,
  scanParallel,
  toJson,
  toSarif,
  buildReadinessReport,
  verifyReadinessReport,
  describeCoverage,
  formatSummary,
} from "../src/index.js";

test("coverage counts skips once in serial, fallback and worker scans and binds them to evidence", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "coverage-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [name, body] of Object.entries({
    "src.ts": "crypto.createECDH('prime256v1');",
    "other.py": "pass",
    "vendor.min.js": "// vendor",
    "huge.ts": " ".repeat(1200),
    "logo.png": "binary",
    "omit.ts": "hidden",
  }))
    await writeFile(join(root, name), body);
  await mkdir(join(root, "node_modules"));
  if (process.platform !== "win32") await symlink("src.ts", join(root, "alias.ts"));
  const opts = { root, maxFileSize: 500, exclude: ["omit.ts"] };
  const result = await scan(opts);
  const { coverage } = result;
  assert.ok(coverage);
  assert.equal(coverage.status, "partial");
  assert.equal(coverage.filesScanned, 2);
  assert.equal(coverage.sourceFiles, 2);
  assert.ok(result.findings.length);
  assert.equal(
    Object.values(coverage.byConfidence).reduce((a, b) => a + b),
    result.findings.length,
  );
  assert.deepEqual(coverage.skipped, {
    unreadable: 0,
    oversized: 1,
    binary: 1,
    excluded: 1,
    ignoredDirectories: 1,
    generated: 1,
    symlinks: process.platform === "win32" ? 0 : 1,
  });
  for (const options of [
    { concurrency: 1 },
    { concurrency: 2, parallelFileThreshold: 1, parallelThresholdBytes: 1, chunkBytes: 1 },
  ]) {
    assert.deepEqual((await scanParallel({ ...opts, ...options })).coverage, coverage);
  }
  assert.deepEqual(toJson(result).coverage, coverage);
  assert.deepEqual(toSarif(result).runs[0]?.properties?.coverage, coverage);
  assert.ok(!describeCoverage(coverage).includes("huge.ts"));
  const report = buildReadinessReport(result);
  assert.ok(verifyReadinessReport(report).valid);
  assert.ok(report.coverage);
  report.coverage.skipped.generated++;
  assert.ok(!verifyReadinessReport(report).valid);
});

test("distinguishes empty, unsupported, missing, disabled source and intentionally filtered inputs", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "coverage-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const empty = await scan({ root });
  assert.equal(empty.coverage?.status, "empty");
  assert.doesNotMatch(formatSummary(empty), /100\/100|✓/);
  assert.equal((toJson(empty).inventory as { readinessStatus: string }).readinessStatus, "unknown");
  await writeFile(join(root, "settings.txt"), "foo");
  assert.equal((await scan({ root })).coverage?.status, "partial");
  assert.equal((await scan({ root, source: false })).coverage?.status, "complete");
  await writeFile(join(root, "app.ts"), "const n=1");
  const missing = await scan({ root, files: ["app.ts", "gone.ts"] });
  assert.equal(missing.coverage?.status, "partial");
  assert.equal(missing.coverage?.skipped.unreadable, 1);
  assert.equal((await scan({ root, exclude: ["settings.txt"] })).coverage?.status, "complete");
});
