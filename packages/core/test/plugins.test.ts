import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import {
  scan,
  scanParallel,
  toSarif,
  parseDetectorPack,
  compileDetectorPacks,
  defaultRegistry,
} from "../src/index.js";

async function sample() {
  return parseDetectorPack(
    JSON.parse(
      await readFile(new URL("../../../examples/detectors/company.json", import.meta.url), "utf8"),
    ),
  );
}
test("custom rules add to built-ins and keep location, suppressions, redaction, scope and worker parity", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "packs-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const pack = await sample();
  await writeFile(
    join(root, "a.ts"),
    "// legacySign()\nconst x=legacySign (sensitiveMaterial);\ncrypto.createECDH('prime256v1');\n// qscan-ignore-next-line\nlegacySign();\nnonlegacySign();",
  );
  await writeFile(join(root, "b.custom"), "legacySign()");
  const opts = { root, detectorPacks: [pack] };
  const result = await scan(opts);
  const own = result.findings.filter((f) => f.ruleId === "company-legacy-sign");
  assert.equal(own.length, 2);
  assert.equal(result.coverage?.sourceFiles, 2);
  assert.ok(result.findings.length > own.length);
  assert.deepEqual(own[0]?.location, { file: "a.ts", line: 2, column: 9 });
  assert.ok(!JSON.stringify(toSarif(result)).includes("sensitiveMaterial"));
  assert.deepEqual(
    (
      await scanParallel({
        ...opts,
        concurrency: 2,
        parallelFileThreshold: 1,
        parallelThresholdBytes: 1,
        chunkBytes: 1,
      })
    ).findings,
    result.findings,
  );
  for (const extra of [{ source: false }, { disabledRules: ["company-legacy-sign"] }]) {
    assert.ok(
      !(await scan({ ...opts, ...extra })).findings.some((f) => f.ruleId === "company-legacy-sign"),
    );
  }
});
test("cache invalidates changed pack contents with unchanged ids", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "packs-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const pack = await sample();
  await writeFile(join(root, "a.custom"), "legacySign()");
  const opts = {
    root,
    files: ["a.custom"],
    detectorPacks: [pack],
    cacheFile: join(root, "cache.json"),
  };
  const before = await scan(opts);
  assert.equal(before.findings.length, 1);
  assert.ok(!(await readFile(opts.cacheFile, "utf8")).includes("legacySign"));
  pack.rules[0]!.match = "otherCall";
  const after = await scan(opts);
  assert.equal(after.findings.length, 0);
  assert.notEqual(before.scope?.settings, after.scope?.settings);
});
test("packs reject invalid metadata, unknown fields, duplicates, collisions and unbounded input", async () => {
  const pack = await sample();
  for (const patch of [
    { version: 2 },
    { extensions: ["*"] },
    { code: "evil" },
    { rules: [] },
    { rules: [...pack.rules, ...pack.rules] },
    { rules: Array(65).fill(pack.rules[0]) },
  ])
    assert.throws(() => parseDetectorPack({ ...pack, ...patch }));
  for (const patch of [
    { mode: "regex" },
    { message: "bad\nmsg" },
    { category: "bad" },
    { id: "../bad" },
    { algorithm: "invented" },
    { match: "" },
  ])
    assert.throws(() => parseDetectorPack({ ...pack, rules: [{ ...pack.rules[0], ...patch }] }));
  assert.throws(() => compileDetectorPacks([pack, pack]), /Duplicate/);
  pack.rules[0]!.id = defaultRegistry.ruleCatalog()[0]!.id;
  assert.throws(() => compileDetectorPacks([pack]), /Duplicate/);
});
test("token boundaries, ASCII case folding, literal metacharacters and config scope", async () => {
  const pack = await sample();
  const rule = pack.rules[0]!;
  const [det] = compileDetectorPacks([
    {
      ...pack,
      scope: "config",
      rules: [
        { ...rule, mode: "token", ignoreCase: true },
        { ...rule, id: "literal-rule", mode: "literal", match: "a+b" },
      ],
    },
  ]);
  assert.equal(det!.scope, "config");
  assert.deepEqual(
    det!
      .detect({ file: "a.ts", content: "LEGACYSIGN\nlegacySignExtended\na+b aaab" })
      .map((f) => f.location.line),
    [1, 3],
  );
});

test("user rules cannot reuse audit ids and skip comments before a call", async () => {
  const { DEP_ADVISORY_RULE, PROVENANCE_RULES } = await import("../src/index.js");
  const pack = await sample();
  for (const rule of [DEP_ADVISORY_RULE, ...PROVENANCE_RULES]) {
    assert.throws(
      () => compileDetectorPacks([{ ...pack, rules: [{ ...pack.rules[0]!, id: rule.id }] }]),
      /Duplicate/,
    );
  }
  const [plugin] = compileDetectorPacks([pack]);
  const content = "/* legacySign() */ legacySign();\r\n/* legacySign() */";
  const findings = plugin!.detect({ file: "src.ts", content });
  assert.equal(findings.length, 1);
  assert.equal(findings[0]?.location.column, 20);
});
