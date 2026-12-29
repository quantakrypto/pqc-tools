import assert from "node:assert/strict";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  scan,
  scanParallel,
  compareScans,
  defaultRegistry,
  toSarif,
  type DetectorPlugin,
  type DetectorPluginRule,
} from "../src/index.js";

const rule: DetectorPluginRule = {
  id: "internal-transport",
  title: "Review transport selection",
  message: "Inspect transport wrapper configuration.",
  category: "tls",
  severity: "high",
  confidence: "medium",
  hndl: false,
};
function detector(): DetectorPlugin {
  return {
    id: "transport-plugin",
    revision: "1.0.0",
    scope: "source",
    extensions: [".ts", ".service"],
    rules: [rule],
    *find({ content }) {
      for (const match of content.matchAll(/localTransport\(\s*legacy\s*\)/g))
        yield { ruleId: rule.id, index: match.index!, matchLength: match[0].length };
    },
  };
}
test("trusted detectors add to built-ins, preserve source coordinates and participate in all gates", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "host-detectors-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(
    join(root, "sample.ts"),
    "// localTransport(legacy)\r\n  localTransport(\r\n legacy); // PRIVATE_INPUT\r\ncrypto.createECDH('prime256v1');\r\n// qscan-ignore-next-line\r\nlocalTransport(legacy);",
  );
  await writeFile(join(root, "control.service"), "enabled");
  const opts = { root, detectorPlugins: [detector()] };
  const scanned = await scan(opts);
  assert.deepEqual(
    scanned.findings.filter((f) => f.ruleId === rule.id).map((f) => f.location),
    [{ file: "sample.ts", line: 2, column: 3, endLine: 3 }],
  );
  assert.ok(scanned.findings.some((f) => f.algorithm === "ECDH"));
  assert.equal(scanned.coverage?.sourceFiles, 2);
  assert.doesNotMatch(JSON.stringify(toSarif(scanned)), /PRIVATE_INPUT/);
  assert.deepEqual(
    (
      await scanParallel({
        ...opts,
        concurrency: 2,
        chunkBytes: 1,
        parallelThresholdBytes: 1,
        parallelFileThreshold: 1,
      })
    ).findings,
    scanned.findings,
  );
  for (const extra of [{ source: false }, { disabledRules: [rule.id] }])
    assert.ok(!(await scan({ ...opts, ...extra })).findings.some((f) => f.ruleId === rule.id));
});
test("callbacks use catalog IDs and cannot replace paths, source or rule metadata", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "host-detectors-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  await writeFile(join(root, "x.service"), "PRIVATE_INPUT");
  const plugin = detector();
  const run = (patch: Partial<DetectorPlugin>) =>
    scan({ root, detectorPlugins: [{ ...plugin, ...patch }] });
  for (const patch of [
    { revision: "" },
    { id: "?" },
    { rules: [] },
    { rules: [rule, rule] },
    { rules: [{ ...rule, id: defaultRegistry.ruleCatalog()[0]!.id }] },
    { id: defaultRegistry.all()[0]!.id },
  ])
    await assert.rejects(run(patch));
  await assert.rejects(run({ find: () => [{ ruleId: "wrong-id", index: 0 }] }), /undeclared/);
  for (const [index, matchLength] of [
    [-1, 1],
    [0, 20],
    [0, 0],
    [0.5, 1],
    [13, 1],
  ])
    await assert.rejects(
      run({ find: () => [{ ruleId: rule.id, index, matchLength }] }),
      /Invalid match bounds/,
    );
  const result = await run({
    find: () => [{ ruleId: rule.id, index: 0, file: "wrong", message: "wrong", snippet: "wrong" }],
  });
  assert.equal(result.findings[0]!.location.file, "x.service");
  assert.equal(result.findings[0]!.message, rule.message);
  assert.doesNotMatch(JSON.stringify(result.findings), /PRIVATE_INPUT|wrong/);
  await assert.rejects(
    scan({
      root,
      detectorPlugins: [plugin],
      detectorPacks: [
        {
          version: 1,
          id: "other",
          extensions: [".service"],
          scope: "source",
          rules: [{ ...rule, mode: "token", match: "any" }],
        },
      ],
    }),
    /Duplicate rule/,
  );
});
test("a new callback revision or changed metadata invalidates cache and historical comparison", async (t) => {
  const parent = await mkdtemp(join(tmpdir(), "host-cache-"));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const root = join(parent, "app.service"),
    cacheFile = join(parent, "cache");
  await writeFile(root, "localTransport(legacy) // PRIVATE_INPUT");
  const plugin = detector();
  const run = (p: DetectorPlugin) => scan({ root, cacheFile, detectorPlugins: [p] });
  const first = await run(plugin);
  assert.equal(first.findings.length, 1);
  assert.doesNotMatch(await readFile(cacheFile, "utf8"), /PRIVATE_INPUT/);
  const second = await run({ ...plugin, revision: "2", find: () => [] });
  assert.deepEqual(second.findings, []);
  assert.equal(compareScans(first, second).comparable, false);
  const third = await run({ ...plugin, revision: "2", rules: [{ ...rule, severity: "low" }] });
  assert.equal(third.findings[0]?.severity, "low");
  assert.notEqual(second.scope?.settings, third.scope?.settings);
});
