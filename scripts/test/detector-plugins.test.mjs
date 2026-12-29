import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { runQscan } from "@quantakrypto/qscan";
import { legacyExports } from "../../examples/detectors/typescript.mjs";

test("qScan runs a trusted parser only when the host registers it", async (t) => {
  const path = await mkdtemp(join(tmpdir(), "qscan-typescript-"));
  t.after(() => rm(path, { recursive: true, force: true }));
  await writeFile(
    join(path, "api.ts"),
    [
      'export { sign as send } from "@company/legacy";',
      'export type { sign } from "@company/legacy";',
      'export { sign } from "@company/new";',
      '// export { sign } from "@company/legacy";',
      'throw new Error("scanned source must never run");',
    ].join("\n"),
  );
  const opts = { path, format: "json", severityThreshold: "medium", parallel: true };
  assert.equal((await runQscan(opts)).result.findings.length, 0);
  const { result, exitCode } = await runQscan(opts, { detectorPlugins: [legacyExports] });
  assert.equal(exitCode, 1);
  assert.deepEqual(
    result.findings.map((f) => [f.ruleId, f.location.line]),
    [["company-legacy-export", 1]],
  );
});
