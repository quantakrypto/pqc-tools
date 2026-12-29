import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { EXIT, runQscan, parseArgs } from "../src/index.js";

test("opt-in coverage gate is independent of severity and protects baseline writes", async (t) => {
  const path = await mkdtemp(join(tmpdir(), "coverage-gate-"));
  t.after(() => rm(path, { recursive: true, force: true }));
  assert.throws(() => parseArgs(["--require-coverage=false"]));
  const args = parseArgs(["--require-coverage", path]);
  assert.equal(args.kind, "run");
  if (args.kind !== "run") return;
  assert.equal((await runQscan(args.options)).exitCode, EXIT.FINDINGS);
  await assert.rejects(
    runQscan({ ...args.options, writeBaseline: join(path, "bad.json") }),
    /complete scan coverage/,
  );
  await writeFile(join(path, "app.ts"), "const n=1");
  assert.equal((await runQscan(args.options)).exitCode, EXIT.OK);
  assert.equal(
    (await runQscan({ ...args.options, source: false, dependencies: false, config: false }))
      .exitCode,
    EXIT.FINDINGS,
  );
  await writeFile(join(path, "vendor.min.js"), "// vendor");
  assert.equal((await runQscan(args.options)).exitCode, EXIT.FINDINGS);
  assert.equal((await runQscan({ path })).exitCode, EXIT.OK);
});
