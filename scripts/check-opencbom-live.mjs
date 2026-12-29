/**
 * Optional live compatibility check. Never reads a dependency file. These
 * public examples come from OpenCBOM's /lookup request in its OpenAPI spec.
 */
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

const examples = ["pkg:npm/jsonwebtoken@9.0.3", "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87"];
const control = "pkg:npm/jsonwebtoken@0.0.0";
const cli = fileURLToPath(new URL("../packages/qscan/dist/cli.js", import.meta.url));
const cwd = await mkdtemp(join(tmpdir(), "qscan-public-api-"));
try {
  const args = [
    cli,
    "dependencies",
    ...[...examples, control].flatMap((p) => ["--purl", p, "--opencbom", p]),
  ];
  const { stdout } = await promisify(execFile)(process.execPath, args, { cwd, timeout: 15000 });
  const { lookup, packages } = JSON.parse(stdout);
  assert.equal(lookup.complete, true);
  assert.equal(lookup.requested, 3);
  assert.equal(packages.length, 3);
  assert.match(lookup.sha256, /^[a-f0-9]{64}$/);
  for (const purl of examples) {
    const item = packages.find((p) => p.purl === purl);
    assert.equal(
      item.status,
      "detected",
      `No classified evidence for ${purl}. Check the current registry and API contract.`,
    );
    assert.equal(item.evidence.kind, "opencbom");
    assert.equal(item.evidence.scannedVersion, purl.slice(purl.lastIndexOf("@") + 1));
    assert.ok(item.assets.length);
    console.log(
      `${purl} — exact match, ${item.assets.length} classified algorithms, coverage ${item.evidence.analysisCoverage ?? "unknown"}`,
    );
  }
  const other = packages.find((p) => p.purl === control);
  assert.equal(other.status, "unknown");
  assert.equal(
    other.reason,
    "version-mismatch",
    "Check if OpenCBOM now scans the control release or changed fallback behavior",
  );
  assert.deepEqual(other.assets, []);
  console.log(`${control} — version mismatch, no evidence assigned`);
  console.log(
    `Data from ${lookup.provider} (${lookup.url}), ${lookup.license} (${lookup.licenseUrl}). ${lookup.changes}`,
  );
  console.log(`Response SHA-256 ${lookup.sha256}`);
} finally {
  await rm(cwd, { force: true, recursive: true });
}
