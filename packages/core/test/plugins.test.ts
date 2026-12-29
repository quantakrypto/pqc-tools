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

async function wrapperPack() {
  return parseDetectorPack(
    JSON.parse(
      await readFile(new URL("../../../examples/detectors/wrappers.json", import.meta.url), "utf8"),
    ),
  );
}

test("sequences respect trivia, quoted examples and whole tokens, reporting one site per start line", async () => {
  const pack = await wrapperPack();
  const [plugin] = compileDetectorPacks([pack]);
  const use = "companyKeys.legacySign(privateName)";
  const source = [
    "// " + use,
    "/* " + use + " */",
    "const example = '" + use + "';",
    'const example2 = "' + use + '";',
    "const example3 = `" + use + "`;",
    "const x = CompanyKeys // service",
    "   ?. /* " + use + " */ SIGNLEGACY",
    "   (",
    "    $payload42",
    "   )",
    "companyKeys.legacySign(42)",
    "companyKeys.legacySign('data')",
    "companyKeys.legacySign(a.b)",
    "other" + use,
    "Ω" + use,
    "companyKeys.legacySignSuffix(value)",
    "companyKeys.legacySign(12name)",
    "companyKeys.legacySign(a, b)",
    "companyKeys.legacySign('example' value)",
    "companyKeys.legacySign(" + "x".repeat(129) + ")",
    "companyKeys.signLegacy(x); " + use,
    "companyKeys::legacySign(y);",
  ].join("\r\n");
  const results = plugin!.detect({ file: "demo.ts", content: source });
  assert.deepEqual(
    results.map((f) => f.location),
    [
      { file: "demo.ts", line: 6, column: 11, endLine: 10 },
      { file: "demo.ts", line: 21, column: 1 },
      { file: "demo.ts", line: 22, column: 1 },
    ],
  );
  assert.ok(results.every((f) => f.sensitive && !f.location.snippet));
  assert.doesNotMatch(JSON.stringify(results), /payload42|privateName/);
  assert.doesNotMatch(JSON.stringify(plugin!.rules), /legacySign|oneOf/);
  const python = [
    '"""',
    use,
    '"""',
    "'''",
    use,
    "'''",
    "# " + use,
    "companyKeys.legacySign( # argument follows",
    "  payload)",
  ].join("\n");
  assert.deepEqual(
    plugin!.detect({ file: "sample.py", content: python }).map((f) => f.location),
    [{ file: "sample.py", line: 8, column: 1, endLine: 9 }],
  );
  assert.equal(
    plugin!.detect({ file: "demo.cpp", content: "companyKeys -> legacySign(x)" }).length,
    1,
  );
  assert.equal(
    plugin!.detect({ file: "demo.rs", content: "fn run<'a>() { " + use + "; }" }).length,
    1,
  );
  assert.equal(plugin!.detect({ file: "demo.go", content: "`" + use + "`; " + use }).length, 1);
});

test("fixed masks allow overlapping matches, reset across files and enforce span and output limits", async () => {
  const pack = await wrapperPack();
  const rule = pack.rules[0]!;
  const compile = (match: unknown) => {
    const custom = parseDetectorPack({ ...pack, rules: [{ ...rule, match, ignoreCase: false }] });
    return compileDetectorPacks([custom])[0]!;
  };
  const overlap = compile([{ oneOf: ["a", "b"] }, "b", "c"]);
  assert.equal(overlap.detect({ file: "a.ts", content: "a b b c" })[0]?.location.column, 3);
  assert.equal(overlap.detect({ file: "a.ts", content: "a b" }).length, 0);
  assert.equal(overlap.detect({ file: "b.ts", content: "c" }).length, 0);
  assert.equal(overlap.detect({ file: "b.ts", content: "A b c" }).length, 0);
  const max = compile([...Array(23).fill({ identifier: true }), "finish"]);
  assert.equal(
    max.detect({ file: "a.ts", content: "n ".repeat(24) + "finish" })[0]?.location.column,
    3,
  );
  const tiny = compile(["x", "("]);
  const manyChoices = compile(Array(24).fill({ oneOf: ["a", "b", "c", "d", "e", "f", "g", "h"] }));
  assert.equal(manyChoices.detect({ file: "a.ts", content: "h ".repeat(24) }).length, 1);
  assert.equal(tiny.detect({ file: "a.ts", content: "x" + " ".repeat(4094) + "(" }).length, 1);
  assert.equal(tiny.detect({ file: "a.ts", content: "x" + " ".repeat(4095) + "(" }).length, 0);
  assert.throws(() => tiny.detect({ file: "a.ts", content: "x(\n".repeat(4097) }), /4096/);
});

test("sequences reject unknown operators, ambiguity and excessive pattern complexity", async () => {
  const pack = await wrapperPack();
  const check = (match: unknown, mode = "sequence") =>
    parseDetectorPack({ ...pack, rules: [{ ...pack.rules[0], mode, match }] });
  for (const match of [
    "legacySign",
    [],
    ["one"],
    Array(25).fill("name"),
    [1, "("],
    ["foo.bar", "("],
    [".*", "("],
    ["name", ""],
    ["name", "x".repeat(129)],
    ["name", null],
    ["name", {}],
    ["name", ["one", "two"]],
    ["name", { regex: "a" }],
    ["name", { identifier: false }],
    ["name", { identifier: "true" }],
    ["name", { oneOf: ["one", "two"], identifier: true }],
    ["name", { oneOf: ["a", { identifier: true }] }],
    ["name", { oneOf: [] }],
    ["name", { oneOf: ["a"] }],
    ["name", { oneOf: ["a", "A"] }],
    ["name", { oneOf: Array.from({ length: 9 }, (_, i) => "name" + i) }],
    ["name", { oneOf: ["a", "b"], extra: true }],
    [{ identifier: true }, "("],
    ["(", { oneOf: [".", "name"] }, ")"],
    Array(9).fill("x".repeat(128)),
  ])
    assert.throws(() => check(match), undefined, JSON.stringify(match));
  assert.throws(() => check(["name", "("], "call"));
  assert.doesNotThrow(() => check([{ oneOf: ["name", "other"] }, "("]));
});

test("sequence packs mix with old modes and preserve coverage, suppressions, workers, cache and redaction", async (t) => {
  const root = await mkdtemp(join(tmpdir(), "pack-sequence-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const pack = await wrapperPack();
  const old = await sample();
  pack.rules.push({ ...old.rules[0]!, id: "old-method", mode: "call", match: "otherCall" });
  const opts = { root, detectorPacks: [pack], files: ["a.ts", "b.ts"] };
  const source = "companyKeys\n .legacySign(secretVariable)\n";
  await writeFile(
    join(root, "a.ts"),
    "// qscan-ignore-next-line\n" + source + source + "otherCall();\n",
  );
  await writeFile(join(root, "b.ts"), "companyKeys?.signLegacy(secondVariable)");
  const serial = await scan(opts);
  assert.deepEqual(
    serial.findings.map((f) => [f.ruleId, f.location.line]),
    [
      ["company-signing-wrapper", 4],
      ["old-method", 6],
      ["company-signing-wrapper", 1],
    ],
  );
  assert.doesNotMatch(JSON.stringify(toSarif(serial)), /secretVariable|secondVariable/);
  const workers = await scanParallel({
    ...opts,
    concurrency: 2,
    parallelFileThreshold: 1,
    parallelThresholdBytes: 1,
    chunkBytes: 1,
  });
  assert.deepEqual(workers.findings, serial.findings);
  assert.deepEqual(workers.scope, serial.scope);
  assert.deepEqual(workers.coverage, serial.coverage);
  const disabled = await scan({ ...opts, disabledRules: ["company-signing-wrapper"] });
  assert.deepEqual(
    disabled.findings.map((f) => f.ruleId),
    ["old-method"],
  );
  const cacheFile = join(root, "cache.json");
  assert.deepEqual((await scan({ ...opts, cacheFile })).findings, serial.findings);
  assert.doesNotMatch(
    await readFile(cacheFile, "utf8"),
    /secretVariable|secondVariable|legacySign/,
  );
  const seq = pack.rules[0]!;
  assert.equal(seq.mode, "sequence");
  seq.match[2] = { oneOf: ["otherName", "otherAlias"] };
  const changed = await scan({ ...opts, cacheFile });
  assert.notEqual(changed.scope?.settings, serial.scope?.settings);
  assert.deepEqual(
    changed.findings.map((f) => f.ruleId),
    ["old-method"],
  );
});
