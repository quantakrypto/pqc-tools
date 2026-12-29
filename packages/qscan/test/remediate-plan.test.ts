import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  chmod,
  link,
  mkdir,
  mkdtemp,
  open,
  readFile,
  rename,
  rm,
  stat,
  symlink,
  writeFile,
  type FileHandle,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";

import { fingerprintFinding, scan, type Finding } from "@quantakrypto/core";
import { parseRemediateArgs, runRemediate, type RemediateOptions } from "../src/index.js";

const legacy = "export const settings = { minVersion: 'TLSv1.1' };\n";
const source = "export const useKey = () => crypto.createECDH('prime256v1');\n";
const checksum = (text: string) => createHash("sha256").update(text).digest("hex");

async function fixture(t: TestContext) {
  const dir = await mkdtemp(join(tmpdir(), "qremediate-plan-"));
  t.after(() => rm(dir, { force: true, recursive: true }));
  const root = join(dir, "app");
  await mkdir(root);
  const a = join(root, "a.ts"),
    b = join(root, "b.ts");
  await writeFile(a, legacy);
  const file = join(dir, "plan.json");
  const base: RemediateOptions = { path: root, mode: "diff", llm: false };
  const apply = (approvePlan: string): RemediateOptions => ({
    ...base,
    mode: "apply",
    applyPlan: file,
    approvePlan,
  });
  return { dir, root, file, a, b, base, apply };
}

test("private plans are reproducible, can be reviewed again and require independent approval", async (t) => {
  const { base, a, dir, file, apply } = await fixture(t);
  await chmod(a, 0o750);
  const first = await runRemediate({ ...base, savePlan: file });
  const saved = await readFile(file, "utf8");
  const approval = checksum(saved);
  assert.deepEqual(first.written, []);
  assert.equal(first.planDigest, approval);
  assert.ok(first.output.includes(approval));
  assert.equal(await readFile(a, "utf8"), legacy);
  assert.match(first.output, /\+.*TLSv1\.3/);
  if (process.platform !== "win32") assert.equal((await stat(file)).mode & 0o777, 0o600);
  await assert.rejects(() => runRemediate({ ...base, savePlan: file }), /EEXIST/);
  const second = await runRemediate({ ...base, savePlan: join(dir, "plan-copy.json") });
  assert.equal(second.planDigest, approval);
  const review = await runRemediate({ ...base, reviewPlan: file });
  assert.equal(review.planDigest, approval);
  assert.ok(first.output.endsWith(review.output));
  assert.equal(await readFile(a, "utf8"), legacy);
  await assert.rejects(
    () => runRemediate({ ...apply(approval), approvePlan: undefined }),
    /--approve-plan/,
  );
  await writeFile(file, saved + "\n");
  await assert.rejects(() => runRemediate(apply(approval)), /digest differs/);
  assert.equal(await readFile(a, "utf8"), legacy);
  await writeFile(file, saved);
  const accepted = await runRemediate(apply(approval));
  assert.deepEqual(accepted.written, ["a.ts"]);
  assert.equal(await readFile(a, "utf8"), legacy.replace("1.1", "1.3"));
  if (process.platform !== "win32") assert.equal((await stat(a)).mode & 0o777, 0o750);
  await assert.rejects(() => runRemediate(apply(approval)), /Stale/);
});

test("one model proposal is saved, displayed and applied byte for byte with no replay calls", async (t) => {
  const { base, file, a, b, apply } = await fixture(t);
  await writeFile(b, source);
  const proposal = "export const answer = 'café';\r\n";
  let calls = 0;
  const hooks = {
    llmPatchSource: async (f: Finding) => ({
      path: f.location.file,
      ruleId: f.ruleId,
      source: "llm" as const,
      newContent: ++calls === 1 ? proposal : "export const unexpected = 1;\n",
    }),
    resolveKey: () => assert.fail("no API key needed"),
    openDraftPr: async () => assert.fail("no PR during plan workflows"),
  };
  const first = await runRemediate({ ...base, savePlan: file, llm: true }, hooks);
  assert.equal(calls, 1);
  assert.match(first.output, /--apply-llm/);
  const approved = apply(first.planDigest!);
  const review = await runRemediate({ ...base, reviewPlan: file }, hooks);
  assert.match(review.output, /llm · node-crypto-ecdh/);
  assert.match(review.output, /café/);
  assert.ok(review.output.includes("\\u{d}"));
  await assert.rejects(() => runRemediate(approved, hooks), /--apply-llm/);
  assert.equal(await readFile(a, "utf8"), legacy, "the first codemod must also wait");
  assert.equal(await readFile(b, "utf8"), source);
  const result = await runRemediate({ ...approved, applyLlm: true }, hooks);
  assert.equal(calls, 1);
  assert.deepEqual(result.written, ["a.ts", "b.ts"]);
  assert.equal(await readFile(b, "utf8"), proposal);
});

test("stale bytes, missing findings and linked later files leave earlier targets untouched", async (t) => {
  const { base, dir, file, a, b, apply } = await fixture(t);
  await writeFile(b, legacy);
  const saved = await runRemediate({ ...base, savePlan: file });
  const approved = apply(saved.planDigest!);
  await writeFile(b, legacy + "// local change\n");
  await assert.rejects(() => runRemediate(approved), /Stale/);
  assert.equal(await readFile(a, "utf8"), legacy);
  await writeFile(b, legacy);
  const outside = join(dir, "outside.ts");
  await rename(b, outside);
  await assert.rejects(() => runRemediate(approved), /Stale/);
  await symlink(outside, b);
  await assert.rejects(() => runRemediate(approved), /Stale|unlinked/);
  await rm(b);
  await link(outside, b);
  await assert.rejects(() => runRemediate(approved), /unlinked/);
  assert.equal(await readFile(a, "utf8"), legacy);
  assert.equal(await readFile(outside, "utf8"), legacy);
});

test("even an approved modified plan must pass path, identity, source and patch verification", async (t) => {
  const { base, file, a, b, apply } = await fixture(t);
  await writeFile(b, legacy);
  await runRemediate({ ...base, savePlan: file });
  const initial = JSON.parse(await readFile(file, "utf8"));
  const [first, last] = initial.patches;
  const cases: Array<[object, RegExp]> = [
    [{ path: "../b.ts" }, /Invalid relative/],
    [{ path: "sub/../b.ts" }, /Invalid relative/],
    [{ path: b }, /Invalid relative/],
    [{ path: "sub\\b.ts" }, /Invalid relative/],
    [{ path: "a.ts" }, /Duplicate/],
    [{ source: "unknown" }, /Invalid plan entry/],
    [{ line: last.line + 1 }, /Stale/],
    [{ fingerprint: "a".repeat(64) }, /Stale/],
    [{ ruleId: "different" }, /Stale/],
    [{ newContent: "export const unrelated = 42;\n" }, /codemod/],
    [{ source: "llm", newContent: legacy }, /verify_fix/],
    [{ source: "llm", newContent: source }, /verify_fix/],
    [{ source: "llm", newContent: "// broad change\n".repeat(61) }, /too broad/],
  ];
  for (const [change, reason] of cases) {
    const bytes = JSON.stringify({ ...initial, patches: [first, { ...last, ...change }] });
    await writeFile(file, bytes);
    await assert.rejects(() => runRemediate({ ...apply(checksum(bytes)), applyLlm: true }), reason);
    assert.equal(await readFile(a, "utf8"), legacy);
    assert.equal(await readFile(b, "utf8"), legacy);
  }
});

test("replay enforces protected-path policy against live scanner results", async (t) => {
  const { base, file, a, root, apply } = await fixture(t);
  await runRemediate({ ...base, savePlan: file });
  const plan = JSON.parse(await readFile(file, "utf8"));
  const name = ".env.ts";
  await writeFile(join(root, name), legacy);
  const finding = (await scan({ root })).findings.find((f) => f.location.file === name);
  assert.ok(finding);
  plan.patches.push({ ...plan.patches[0], path: name, fingerprint: fingerprintFinding(finding) });
  const bytes = JSON.stringify(plan);
  await writeFile(file, bytes);
  await assert.rejects(() => runRemediate(apply(checksum(bytes))), /protected path/);
  assert.equal(await readFile(a, "utf8"), legacy);
  assert.equal(await readFile(join(root, name), "utf8"), legacy);
});

test("single-file selection works and malformed plans produce no edit", async (t) => {
  const { a, base, file, apply } = await fixture(t);
  const first = await runRemediate({ ...base, path: a, savePlan: file });
  const saved = await readFile(file, "utf8");
  for (const data of [
    "{invalid",
    "null",
    "{}",
    JSON.stringify({ ...JSON.parse(saved), toolVersion: "unrelated" }),
  ]) {
    await writeFile(file, data);
    await assert.rejects(() => runRemediate({ ...apply(checksum(data)), path: a }), /Invalid plan/);
    assert.equal(await readFile(a, "utf8"), legacy);
  }
  await writeFile(file, saved);
  const result = await runRemediate({ ...apply(first.planDigest!), path: a });
  assert.deepEqual(result.written, ["a.ts"]);
});

test("a write failure on a later file rolls back all started writes", async (t) => {
  const { base, a, b, file, apply } = await fixture(t);
  await writeFile(b, legacy);
  const first = await runRemediate({ ...base, savePlan: file });
  const sample = await open(a, "r");
  const prototype = Object.getPrototypeOf(sample) as FileHandle;
  await sample.close();
  const sync = prototype.sync;
  let attempts = 0;
  const mocked = t.mock.method(prototype, "sync", async function (this: FileHandle) {
    if (++attempts === 2) throw new Error("simulated second write failure");
    await sync.call(this);
  });
  try {
    await assert.rejects(() => runRemediate(apply(first.planDigest!)), /simulated second/);
  } finally {
    mocked.mock.restore();
  }
  assert.equal(attempts, 4);
  assert.equal(await readFile(a, "utf8"), legacy);
  assert.equal(await readFile(b, "utf8"), legacy);
});

test("a scan with no verified candidates leaves no empty or misleading plan", async (t) => {
  const { base, a, file } = await fixture(t);
  await writeFile(a, "export const x = 1;\n");
  const result = await runRemediate({ ...base, savePlan: file });
  assert.match(result.output, /No plan saved/);
  assert.equal(result.planDigest, undefined);
  await assert.rejects(() => stat(file), /ENOENT/);
});

test("plan flags require explicit separate approval and keep replay offline", () => {
  const approval = "a".repeat(64);
  const apply = ["--apply-plan", "saved.json", "--approve-plan", approval];
  assert.deepEqual(parseRemediateArgs(apply), {
    kind: "run",
    options: {
      path: ".",
      mode: "apply",
      llm: false,
      applyPlan: "saved.json",
      approvePlan: approval,
    },
  });
  assert.equal(parseRemediateArgs(["--save-plan=test.json", "--llm"]).kind, "run");
  assert.equal(parseRemediateArgs(["--review-plan", "saved.json"]).kind, "run");
  assert.equal(parseRemediateArgs([...apply, "--apply-llm"]).kind, "run");
  for (const args of [
    ["--apply-plan", "saved.json"],
    ["--approve-plan", approval],
    ["--save-plan", "--llm"],
    ["--llm-model", "--save-plan", "x"],
    ["--save-plan", "x", "--mode", "apply"],
    ["--review-plan", "x", "--mode", "pr"],
    [...apply, "--mode", "diff"],
    [...apply, "--llm"],
    [...apply, "--save-plan", "y"],
    [...apply, "--apply-llm=false"],
    [...apply, "--approve-plan", approval],
    [...apply, "--review-plan", "x"],
    [...apply, "--max-llm", "1"],
  ])
    assert.equal(parseRemediateArgs(args).kind, "error", args.join(" "));
});

test("provider hooks require opt-in and never receive protected or undecodable content", async (t) => {
  const { base, root, a, file } = await fixture(t);
  let calls = 0;
  const hooks = {
    llmPatchSource: async () => {
      calls++;
      return null;
    },
  };
  await writeFile(a, source);
  await runRemediate(base, hooks);
  await runRemediate({ ...base, savePlan: file }, hooks);
  assert.equal(calls, 0);
  await rename(a, join(root, ".env.ts"));
  const protectedResult = await runRemediate({ ...base, llm: true, savePlan: file }, hooks);
  assert.match(protectedResult.output, /protected path/);
  assert.equal(calls, 0);
  await writeFile(a, Buffer.concat([Buffer.from(source + "// "), Buffer.from([0xff])]));
  for (const savePlan of [file, undefined]) {
    await assert.rejects(() => runRemediate({ ...base, llm: true, savePlan }, hooks), /UTF-8/);
    assert.equal(calls, 0);
  }
  await assert.rejects(() => stat(file), /ENOENT/);
});

test("codemods take priority over earlier same-file model edits and disclose surviving rules", async (t) => {
  const { base, file, a, apply } = await fixture(t);
  await writeFile(a, source + legacy);
  const hooks = {
    llmPatchSource: async () => assert.fail("the file already has a verified codemod"),
  };
  const saved = await runRemediate({ ...base, llm: true, savePlan: file }, hooks);
  const plan = JSON.parse(await readFile(file, "utf8"));
  assert.equal(plan.patches.length, 1);
  assert.equal(plan.patches[0].source, "codemod");
  const review = await runRemediate({ ...base, reviewPlan: file });
  const applied = await runRemediate(apply(saved.planDigest!));
  for (const result of [saved, review, applied]) {
    assert.match(result.output, /Deferred 1 same-file/);
    assert.match(result.output, /node-crypto-ecdh a\.ts:1/);
  }
  assert.equal(await readFile(a, "utf8"), source + legacy.replace("1.1", "1.3"));
  await writeFile(a, source + legacy);
  const direct = await runRemediate({ ...base, mode: "apply", llm: true }, hooks);
  assert.match(direct.output, /Deferred 1 same-file/);
  assert.equal(await readFile(a, "utf8"), source + legacy.replace("1.1", "1.3"));
});

test("plan parsing rejects duplicate members at any level, even with a newly approved digest", async (t) => {
  const { base, file, a, apply } = await fixture(t);
  await runRemediate({ ...base, savePlan: file });
  const original = await readFile(file, "utf8");
  for (const bytes of [
    original.replace('"version":', '"version": 2, "version":'),
    original.replace('"newContent":', '"newContent": "other", "newContent":'),
    original.replace('"newContent":', '"new\\u0043ontent": "other", "newContent":'),
  ]) {
    await writeFile(file, bytes);
    await assert.rejects(() => runRemediate({ ...base, reviewPlan: file }), /Invalid plan JSON/);
    await assert.rejects(() => runRemediate(apply(checksum(bytes))), /Invalid plan JSON/);
    assert.equal(await readFile(a, "utf8"), legacy);
  }
});

test("saving and loading enforce the same plan byte limit before writing or parsing", async (t) => {
  const { base, file, dir } = await fixture(t);
  await runRemediate({ ...base, savePlan: file });
  const plan = JSON.parse(await readFile(file, "utf8"));
  const size = 16 * 1024 * 1024;
  plan.patches[0].newContent = "é".repeat(size / 2);
  const { savePlan, loadPlan } = await import("../src/remediate-plan.js");
  const destination = join(dir, "big.json");
  await assert.rejects(() => savePlan(destination, plan), /16 MiB/);
  await assert.rejects(() => stat(destination), /ENOENT/);
  await writeFile(destination, Buffer.alloc(size + 1));
  await assert.rejects(() => loadPlan(destination), /16777216 bytes/);
});
