import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runQscan, parseArgs } from "../src/index.js";

test("qscan explicitly loads only bounded, unambiguous local packs", async (t) => {
  const path = await mkdtemp(join(tmpdir(), "packs-"));
  t.after(() => rm(path, { recursive: true, force: true }));
  await writeFile(join(path, "a.custom"), "legacySign()");
  const file = fileURLToPath(new URL("../../../examples/detectors/company.json", import.meta.url));
  const args = parseArgs([path, "--detector-pack", file]);
  assert.equal(args.kind, "run");
  if (args.kind !== "run") return;
  assert.equal((await runQscan(args.options)).result.findings[0]?.ruleId, "company-legacy-sign");
  const bad = join(path, "pack.json");
  await writeFile(bad, '{"version":1,"version":2}');
  await assert.rejects(runQscan({ path, detectorPackFiles: [bad] }), /duplicate JSON/);
  await writeFile(bad, " ".repeat(256 * 1024 + 1));
  await assert.rejects(runQscan({ path, detectorPackFiles: [bad] }), /at most/);
});
