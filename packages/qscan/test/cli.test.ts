/**
 * CLI-shell tests for `main()`: the meta paths (help/version), usage errors,
 * and the argv → exit-code wiring. Output streams are captured rather than
 * printed. `main()` drives the genuine `@quantakrypto/core` scanner, so the
 * scan-outcome exit codes (clean → 0, findings → 1, bad path → 2) are asserted
 * deterministically here against real temp fixtures.
 */

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import process from "node:process";
import { test } from "node:test";

import { main } from "../src/cli.js";
import { EXIT } from "../src/index.js";

/**
 * Materialize a fixture the REAL core scanner (which `main()` uses by default)
 * flags: an RSA key-generation call is a `node-crypto-keygen` finding at `high`.
 * `main()` runs the genuine detector pipeline, so its exit code is deterministic
 * — no `scanFn` injection and no "either 0/1/2" tolerance is needed here.
 */
async function makeCryptoFixture(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qscan-cli-"));
  await writeFile(
    join(dir, "keys.ts"),
    "import { generateKeyPairSync } from 'node:crypto';\n" +
      "export const k = () => generateKeyPairSync('rsa', { modulusLength: 2048 });\n",
    "utf8",
  );
  return dir;
}

/** A fixture with no crypto at all — the scanner must find nothing (exit 0). */
async function makeCleanFixture(): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "qscan-cli-"));
  await writeFile(
    join(dir, "util.ts"),
    "export const add = (a: number, b: number) => a + b;\n",
    "utf8",
  );
  return dir;
}

/** Capture stdout + stderr written during `fn`. */
async function capture(
  fn: () => Promise<number>,
): Promise<{ code: number; out: string; err: string }> {
  const origOut = process.stdout.write.bind(process.stdout);
  const origErr = process.stderr.write.bind(process.stderr);
  let out = "";
  let err = "";
  // @ts-expect-error narrow override for the test
  process.stdout.write = (chunk: string) => ((out += chunk), true);
  // @ts-expect-error narrow override for the test
  process.stderr.write = (chunk: string) => ((err += chunk), true);
  try {
    const code = await fn();
    return { code, out, err };
  } finally {
    process.stdout.write = origOut;
    process.stderr.write = origErr;
  }
}

test("--help prints usage and exits 0", async () => {
  const { code, out } = await capture(() => main(["--help"]));
  assert.equal(code, EXIT.OK);
  assert.match(out, /USAGE/);
  assert.match(out, /--severity-threshold/);
  assert.match(out, /EXIT CODES/);
});

test("--version prints a version line and exits 0", async () => {
  const { code, out } = await capture(() => main(["--version"]));
  assert.equal(code, EXIT.OK);
  assert.match(out, /^qscan \d+\.\d+\.\d+/);
});

test("unknown flag exits 2 with a hint to --help", async () => {
  const { code, err } = await capture(() => main(["--bogus"]));
  assert.equal(code, EXIT.ERROR);
  assert.match(err, /unknown option/);
  assert.match(err, /--help/);
});

test("invalid format exits 2", async () => {
  const { code, err } = await capture(() => main(["--format", "xml"]));
  assert.equal(code, EXIT.ERROR);
  assert.match(err, /invalid --format/);
});

test("--write-baseline writes a baseline of the real findings and exits 0", async () => {
  const dir = await makeCryptoFixture();
  try {
    const baseline = join(dir, "b.json");
    const { code } = await capture(() => main([dir, "--write-baseline", baseline]));
    // Writing a baseline is a bookkeeping run: exit 0 regardless of findings.
    assert.equal(code, EXIT.OK);
    const written = JSON.parse(await readFile(baseline, "utf8")) as { fingerprints: unknown[] };
    assert.ok(
      Array.isArray(written.fingerprints) && written.fingerprints.length >= 1,
      "the RSA finding is recorded as a baseline fingerprint",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("scanning a directory with classical crypto exits 1 (FINDINGS)", async () => {
  // main() drives the genuine core scanner; an RSA keygen call is a real finding.
  const dir = await makeCryptoFixture();
  try {
    const { code } = await capture(() => main([dir, "--severity-threshold", "high"]));
    assert.equal(code, EXIT.FINDINGS);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("scanning a directory with no crypto exits 0 (clean)", async () => {
  const dir = await makeCleanFixture();
  try {
    const { code } = await capture(() => main([dir]));
    assert.equal(code, EXIT.OK);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a missing scan path exits 2 with a friendly message (not a raw ENOENT)", async () => {
  const missing = join(tmpdir(), "qscan-does-not-exist-9c3f1a2b", "nope");
  const { code, err } = await capture(() => main([missing]));
  assert.equal(code, EXIT.ERROR);
  assert.match(err, /path not found/);
  assert.doesNotMatch(err, /ENOENT/, "the raw stat error should not leak to the user");
});

test("report is written to a file as parseable JSON containing the real findings", async () => {
  const dir = await makeCryptoFixture();
  try {
    const outFile = join(dir, "report.json");
    const { code } = await capture(() => main([dir, "--format", "json", "-o", outFile]));
    assert.equal(code, EXIT.FINDINGS);
    const report = JSON.parse(await readFile(outFile, "utf8")) as {
      findings: { ruleId: string }[];
    };
    assert.ok(
      report.findings.some((f) => f.ruleId === "node-crypto-keygen"),
      "the RSA keygen finding is present in the written JSON report",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("crypto-agility emit writes a valid manifest to stdout and always exits 0", async () => {
  // A repo WITH classical crypto: a normal scan exits 1, but the emit must exit 0.
  const dir = await makeCryptoFixture();
  try {
    const { code, out } = await capture(() => main(["crypto-agility", "emit", dir]));
    assert.equal(code, EXIT.OK, "emit is additive and never fails CI");
    const manifest = JSON.parse(out) as {
      version: number;
      manifestType: string;
      posture: { quantumVulnerable: { total: number } };
      cbomSummary: { algorithmFamilies: { family: string }[] };
    };
    assert.equal(manifest.version, 1);
    assert.equal(manifest.manifestType, "crypto-agility");
    assert.ok(manifest.posture.quantumVulnerable.total >= 1);
    assert.ok(manifest.cbomSummary.algorithmFamilies.length >= 1);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("--crypto-agility flag is equivalent to the emit subcommand (exit 0)", async () => {
  const dir = await makeCryptoFixture();
  try {
    const { code, out } = await capture(() =>
      main([dir, "--crypto-agility", "--attestation", "https://example.com/cred", "--hybrid-kex"]),
    );
    assert.equal(code, EXIT.OK);
    const m = JSON.parse(out) as {
      attestation?: { url: string };
      posture: { hybridKexInUse: boolean | null };
    };
    assert.deepEqual(m.attestation, { url: "https://example.com/cred" });
    assert.equal(m.posture.hybridKexInUse, true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("crypto-agility emit round-trips through validate (exit 0)", async () => {
  const dir = await makeCryptoFixture();
  try {
    const manifestFile = join(dir, "crypto-agility.json");
    const emit = await capture(() => main(["crypto-agility", "emit", dir, "-o", manifestFile]));
    assert.equal(emit.code, EXIT.OK);
    const { code, out } = await capture(() => main(["crypto-agility", "validate", manifestFile]));
    assert.equal(code, EXIT.OK);
    assert.match(out, /valid crypto-agility manifest/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("crypto-agility validate rejects a malformed manifest (exit 1)", async () => {
  const dir = await makeCleanFixture();
  try {
    const bad = join(dir, "bad.json");
    await writeFile(bad, JSON.stringify({ version: 1 }), "utf8");
    const { code, err } = await capture(() => main(["crypto-agility", "validate", bad]));
    assert.equal(code, EXIT.FINDINGS);
    assert.match(err, /not a valid crypto-agility manifest/);
    assert.match(err, /missing required field: posture/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("crypto-agility validate rejects non-JSON (exit 1)", async () => {
  const dir = await makeCleanFixture();
  try {
    const bad = join(dir, "notjson.json");
    await writeFile(bad, "this is not json", "utf8");
    const { code, err } = await capture(() => main(["crypto-agility", "validate", bad]));
    assert.equal(code, EXIT.FINDINGS);
    assert.match(err, /not valid JSON/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("crypto-agility validate on a missing file exits 2", async () => {
  const missing = join(tmpdir(), "qscan-no-manifest-7a1b", "x.json");
  const { code, err } = await capture(() => main(["crypto-agility", "validate", missing]));
  assert.equal(code, EXIT.ERROR);
  assert.match(err, /path not found/);
});

test("crypto-agility with no subcommand is a usage error (exit 2)", async () => {
  const { code, err } = await capture(() => main(["crypto-agility"]));
  assert.equal(code, EXIT.ERROR);
  assert.match(err, /requires a subcommand/);
});

test("writing a baseline still reports skipped Python audits", async (t) => {
  const dir = await makeCleanFixture();
  t.after(() => rm(dir, { recursive: true, force: true }));
  await writeFile(join(dir, "pyproject.toml"), '[project]\nname = "demo"\n');
  const { code, err } = await capture(() =>
    main([dir, "--audit", "--write-baseline", join(dir, "baseline.json")]),
  );
  assert.equal(code, EXIT.OK);
  assert.match(err, /pyproject\.toml skipped/);
  assert.match(err, /wrote baseline/);
});

test("v2 emit and verify bind a native source scan and reject tampered bytes", async (t) => {
  const dir = await makeCryptoFixture();
  t.after(() => rm(dir, { recursive: true, force: true }));
  const source = join(dir, "qscan-v1.json");
  const manifest = join(dir, "manifest.json");
  const profiles = join(dir, "profiles.json");
  await writeFile(
    profiles,
    await readFile(new URL("../../core/test/fixtures/agility/profiles.json", import.meta.url)),
  );
  const flags = [
    "--repository",
    "example/project",
    "--commit",
    "1234",
    "--profiles",
    profiles,
    "--expires-at",
    new Date(Date.now() + 86400000).toISOString(),
  ];
  const emit = ["crypto-agility", "emit", dir, "--manifest-version", "2", ...flags, "-o", manifest];
  const verify = ["crypto-agility", "verify", manifest, "--source", source, ...flags];
  const result = await capture(() => main(emit));
  assert.equal(result.code, 0, result.err);
  const v1 = await readFile(source, "utf8");
  const v2 = JSON.parse(await readFile(manifest, "utf8"));
  assert.equal(JSON.parse(v1).subject.repository, "example/project");
  assert.ok(
    v2.observations.some((o) => o.capability === "source-uses:RSA" && o.method === "inferred"),
  );
  assert.equal(v2.observations.at(-1).value, "unknown");
  assert.equal((await capture(() => main(["crypto-agility", "validate", manifest]))).code, 0);
  const checked = await capture(() => main(verify));
  assert.equal(checked.code, 0, checked.err);
  assert.match(checked.out, /unverified/);
  assert.equal((await capture(() => main(emit))).code, 2);
  assert.equal(await readFile(source, "utf8"), v1);
  await writeFile(source, v1 + " ");
  assert.equal((await capture(() => main(verify))).code, 1);
  assert.equal((await capture(() => main(["crypto-agility", "verify", manifest]))).code, 2);
});

test("v2 conversion matches the reference output and preserves every original input", async (t) => {
  const dir = await makeCleanFixture();
  t.after(() => rm(dir, { recursive: true, force: true }));
  const fixture = (name: string) =>
    readFile(new URL("../../core/test/fixtures/agility/" + name, import.meta.url));
  const source = join(dir, "original.json");
  const profiles = join(dir, "profiles.json");
  await writeFile(source, await fixture("qscan-v1.txt"));
  await writeFile(profiles, await fixture("profiles.json"));
  const args = [
    "crypto-agility",
    "emit",
    "--manifest-version=2",
    "--source",
    source,
    "--repository",
    "quantakrypto/test-fixture",
    "--commit",
    "1".repeat(40),
    "--profiles",
    profiles,
    "--expires-at",
    "2026-10-13T00:00:00Z",
  ];
  const result = await capture(() => main(args));
  assert.equal(result.code, 0, result.err);
  assert.deepEqual(Buffer.from(result.out), await fixture("qscan-v2.txt"));
  for (const extra of [
    ["--hybrid-kex"],
    [dir],
    ["-o", source],
    ["-o", profiles],
    ["-o", join(dir, "qscan-v1.json")],
  ]) {
    assert.equal((await capture(() => main([...args, ...extra]))).code, 2);
  }
  const target = join(dir, "v2.json");
  assert.equal((await capture(() => main([...args, "-o", target]))).code, 0);
  assert.deepEqual(await readFile(target), await fixture("qscan-v2.txt"));
  assert.deepEqual(await readFile(join(dir, "qscan-v1.json")), await readFile(source));
  assert.deepEqual(await readFile(source), await fixture("qscan-v1.txt"));
  assert.deepEqual(await readFile(profiles), await fixture("profiles.json"));
  assert.equal((await capture(() => main([...args, "-o", join(dir, "other.json")]))).code, 2);
  await writeFile(target, '{"version":1,"version":2}');
  assert.match(
    (await capture(() => main(["crypto-agility", "validate", target]))).err,
    /duplicate JSON member/,
  );
});

test("diff reads saved redacted JSON offline, and does not infer resolutions from a baseline", async (t) => {
  const root = await makeCryptoFixture();
  const reports = await mkdtemp(join(tmpdir(), "qscan-diff-"));
  t.after(async () => {
    for (const dir of [root, reports]) await rm(dir, { recursive: true, force: true });
  });
  const before = join(reports, "before.json");
  const after = join(reports, "after.json");
  const base = join(reports, "baseline.json");
  const args = [root, "--format", "json", "--no-snippets", "--output"];
  assert.equal((await capture(() => main([...args, before]))).code, EXIT.FINDINGS);
  assert.equal((await capture(() => main([root, "--write-baseline", base]))).code, EXIT.OK);
  assert.equal((await capture(() => main([...args, after, "--baseline", base]))).code, EXIT.OK);
  const diff = ["diff", before, after];
  const partial = await capture(() => main([...diff, "--format=json"]));
  assert.equal(partial.code, EXIT.OK, partial.err);
  assert.equal(JSON.parse(partial.out).resolved.length, 0);
  assert.equal(JSON.parse(partial.out).onlyBefore.length, 1);
  await writeFile(join(root, "keys.ts"), "export const x = 1;\n");
  assert.equal((await capture(() => main([...args, after]))).code, EXIT.OK);
  await rm(root, { recursive: true, force: true });
  const observed = await capture(() => main(diff));
  assert.equal(observed.code, EXIT.OK, observed.err);
  assert.match(observed.out, /Resolved \(1\)/);
  assert.match(observed.out, /node-crypto-keygen/);
  assert.doesNotMatch(observed.out, /generateKeyPairSync/);
  assert.equal((await capture(() => main([...diff, "--format", "sarif"]))).code, EXIT.ERROR);
  assert.equal((await capture(() => main(["diff", before, base]))).code, EXIT.ERROR);
  await writeFile(after, '{"root":"a","root":"b"}');
  assert.match((await capture(() => main(diff))).err, /Invalid JSON/);
  await writeFile(after, "{ malformed private text");
  const bad = await capture(() => main(diff));
  assert.equal(bad.code, EXIT.ERROR);
  assert.doesNotMatch(bad.err, /private text/);
});

test("dependencies is offline by default and preserves local evidence on optional transport failure", async (t) => {
  const dir = await makeCleanFixture();
  t.after(() => rm(dir, { recursive: true, force: true }));
  const lock = join(dir, "package-lock.json");
  const cbom = join(dir, "package.cdx.json");
  const local = "pkg:npm/local-only@1.0.0";
  const remote = "pkg:npm/public-demo@2.0.0";
  const raw = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: { "local-only": "1.0.0" } },
      "node_modules/local-only": { version: "1.0.0", private: true },
      "node_modules/public-demo": {
        version: "2.0.0",
        resolved: "https://registry.npmjs.org/public-demo/-/public-demo-2.0.0.tgz",
      },
    },
  });
  await writeFile(lock, raw);
  await writeFile(
    cbom,
    JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      metadata: { component: { purl: local } },
      components: [
        {
          type: "cryptographic-asset",
          name: "fixture",
          cryptoProperties: { assetType: "algorithm" },
        },
      ],
    }),
  );
  const calls: string[] = [];
  t.mock.method(globalThis, "fetch", async (_url, init) => {
    calls.push(init.body);
    throw new Error("fixture transport unavailable");
  });
  const args = ["dependencies", lock, "--cbom", cbom];
  const offline = await capture(() => main(args));
  assert.equal(offline.code, 0, offline.err);
  assert.deepEqual(
    JSON.parse(offline.out).packages.map((p) => p.status),
    ["detected", "unknown"],
  );
  assert.equal((await capture(() => main([...args, "-o", lock]))).code, 2);
  assert.equal((await capture(() => main([...args, "--opencbom", remote, "-o", lock]))).code, 2);
  assert.equal(await readFile(lock, "utf8"), raw);
  assert.equal((await capture(() => main([...args, "--opencbom", local]))).code, 2);
  assert.equal((await capture(() => main([...args, "--opencbom"]))).code, 2);
  assert.equal((await capture(() => main(["dependencies", "--purl", remote]))).code, 0);
  assert.deepEqual(calls, []);
  const failed = await capture(() => main([...args, "--opencbom", remote]));
  assert.equal(failed.code, 2);
  assert.match(failed.err, /incomplete/);
  assert.deepEqual(calls, [JSON.stringify({ purls: [remote] })]);
  const report = JSON.parse(failed.out);
  assert.equal(report.lookup.complete, false);
  assert.equal(report.packages[0].status, "detected");
  assert.equal(report.packages[1].reason, "lookup-failed");
});
