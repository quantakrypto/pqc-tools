import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import {
  buildCryptoAgilityManifestV2 as build,
  encodeCryptoAgilityManifestV2 as encode,
  validateCryptoAgilityManifestV2 as validate,
  verifyCryptoAgilityManifestV2 as verify,
  parseBoundedJson,
} from "../src/index.js";

// Exact reference input and tools/qscan.py output at quantakrypto/crypto-agility@00341b6.
// Keep the byte fixtures outside JSON formatters, including their final line feeds.
const fixture = (name: string) =>
  readFileSync(new URL("./fixtures/agility/" + name, import.meta.url));
const raw = fixture("qscan-v1.txt");
const profiles = JSON.parse(fixture("profiles.json").toString());
const opts = {
  repository: "quantakrypto/test-fixture",
  commit: "1".repeat(40),
  expiresAt: "2026-10-13T00:00:00Z",
  profiles,
};
const now = new Date("2026-10-12T00:00:00Z");
const bytes = (v: unknown) => Buffer.from(JSON.stringify(v));

test("pinned Python converter and TypeScript produce identical UTF-8 bytes", () => {
  const m = build(raw, opts);
  assert.deepEqual(Buffer.from(encode(m)), fixture("qscan-v2.txt"));
  assert.deepEqual(verify(m, raw, { ...opts, now }), { valid: true, errors: [] });
  assert.equal(validate(m).valid, true);
  for (const name of ["minimal-v2.json", "crypto-agility-v2.json"]) {
    assert.deepEqual(validate(parseBoundedJson(fixture(name))), { valid: true, errors: [] });
  }
});

test("source ordering, explicit declarations, zero counts and unknown hybrid status", () => {
  const source = JSON.parse(raw.toString());
  const family = source.cbomSummary.algorithmFamilies[0];
  source.cbomSummary.algorithmFamilies = [family, { ...family, family: "AAAA", count: 0 }];
  const additional = { ...profiles[0], id: "a" };
  const input = [...profiles, additional];
  for (const [hybrid, value] of [
    [true, "supported"],
    [false, "unsupported"],
    [null, "unknown"],
  ]) {
    source.posture.hybridKexInUse = hybrid;
    const m = build(bytes(source), { ...opts, profiles: input });
    assert.deepEqual(
      m.observations.map((o) => [o.id, o.method, o.value]),
      [
        ["qscan-family-1", "inferred", "supported"],
        ["qscan-hybrid-declaration", "declared", value],
      ],
    );
    assert.equal(m.profiles[0].id, "a");
    assert.deepEqual(input, [...profiles, additional]);
    m.profiles[0].authentication.push("example");
    assert.deepEqual(additional.authentication, []);
  }
});

test("reject ambiguous bytes, oversized or deeply nested JSON, and invalid UTF-8", () => {
  for (const bytes of [
    Buffer.from(String.raw`{"a":{"b":1,"\u0062":2}}`),
    Buffer.from('{"q":1e309}'),
    Buffer.alloc(1_048_577),
    Buffer.from("[".repeat(17) + "]".repeat(17)),
    Buffer.from([0xff]),
  ])
    assert.throws(() => parseBoundedJson(bytes));
  assert.deepEqual(parseBoundedJson(bytes([{ a: '{"a" : 1}' }, { a: "ok" }])), [
    { a: '{"a" : 1}' },
    { a: "ok" },
  ]);
});

test("reject invalid metadata, expired intervals, duplicate claims and runtime evidence in profiles", () => {
  const source = JSON.parse(raw.toString());
  for (const patch of [
    { generator: { name: "other", version: "1" } },
    { generator: { name: "qScan", version: "" } },
    { generatedAt: "2026-02-29T00:00:00Z" },
    { generatedAt: "2026-02-25T24:00:00Z" },
    { generatedAt: "2026-02-25T00:00:00+00:00" },
    { attestation: { url: "invalid" } },
    { conformance: { policy: "x", status: "bad" } },
    { cbomSummary: { ...source.cbomSummary, assetCount: 1.5 } },
    {
      cbomSummary: {
        ...source.cbomSummary,
        algorithmFamilies: [
          ...source.cbomSummary.algorithmFamilies,
          ...source.cbomSummary.algorithmFamilies,
        ],
      },
    },
  ])
    assert.throws(() => build(bytes({ ...source, ...patch }), opts));
  for (const patch of [
    { repository: "other" },
    { commit: "other" },
    { profiles: [] },
    { profiles: [...profiles, ...profiles] },
    { profiles: [{ ...profiles[0], evidenceIds: ["qscan-source"] }] },
    { expiresAt: source.generatedAt },
  ]) {
    assert.throws(() => build(raw, { ...opts, ...patch }));
  }
  const precise = bytes({ ...source, generatedAt: "2026-10-11T00:00:00.000001Z" });
  assert.equal(
    build(precise, { ...opts, expiresAt: "2026-10-11T00:00:00.000002Z" }).generatedAt,
    "2026-10-11T00:00:00.000001Z",
  );
});

test("v2 shape, collection limits, references and digest widths", () => {
  const m = build(raw, opts);
  const evidence = m.evidence![0];
  for (const patch of [
    { extra: true },
    { version: 1 },
    { profiles: Array(65).fill(profiles[0]) },
    { profiles: [{ ...profiles[0], authentication: ["one", "one"] }] },
    { profiles: [{ ...profiles[0], protocol: "a".repeat(2049) }] },
    { evidence: [{ ...evidence, digest: { algorithm: "sha-384", value: "a".repeat(64) } }] },
    { evidence: [{ ...evidence, subjectId: "other" }] },
    { evidence: [] },
    { observations: [...m.observations, ...m.observations] },
    { migration: [{ id: "m", usage: "other", status: "planned", profileIds: ["absent"] }] },
    { exceptions: [{ findingId: "x", reason: "x", expiresAt: "yesterday" }] },
  ])
    assert.equal(validate({ ...m, ...patch }).valid, false);
  assert.equal(
    validate({
      ...m,
      evidence: [{ ...evidence, digest: { algorithm: "sha-512", value: "a".repeat(128) } }],
    }).valid,
    true,
  );
});

test("local verification checks the entire projection, caller identity, optional declarations and freshness", () => {
  const m = build(raw, opts);
  const verifyOpts = { ...opts, now };
  assert.equal(verify(m, Buffer.concat([raw, Buffer.from("\n")]), verifyOpts).valid, false);
  for (const changes of [
    { commit: "other" },
    { repository: "other" },
    { expiresAt: "2026-10-14T00:00:00Z" },
    { profiles: [{ ...profiles[0], id: "other" }] },
    { now: new Date(opts.expiresAt) },
    { now: new Date("2026-10-10T00:00:00Z") },
  ]) {
    assert.equal(verify(m, raw, { ...verifyOpts, ...changes }).valid, false);
  }
  m.observations[0].method = "observed";
  assert.equal(validate(m).valid, true);
  assert.equal(verify(m, raw, verifyOpts).valid, false);
});
