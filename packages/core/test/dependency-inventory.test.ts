import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { buildDependencyInventory as inventory } from "../src/index.js";

const first = "pkg:npm/%40example/first@1.2.3";
const second = "pkg:npm/second@2.0.0";
const direct = {
  name: "@example/first",
  version: "1.2.3",
  resolved: "https://registry.npmjs.org/@example/first/-/first-1.2.3.tgz",
};
const sub = { version: "2.0.0", resolved: "https://registry.npmjs.org/second/-/second-2.0.0.tgz" };
const lock = {
  lockfileVersion: 3,
  packages: {
    "": { dependencies: { alias: "npm:@example/first@^1" } },
    "node_modules/alias": direct,
    "node_modules/alias/node_modules/second": sub,
    "node_modules/second": sub,
    "node_modules/local": { link: true, resolved: "packages/local" },
    "packages/local": { name: "local", version: "1.0.0" },
    "node_modules/no-release": { version: "^1.0.0" },
  },
};

const cbom = {
  bomFormat: "CycloneDX",
  specVersion: "1.6",
  serialNumber: "urn:uuid:12345678-1234-4234-8234-123456789abc",
  metadata: { component: { purl: second, name: "second", version: "2.0.0", type: "library" } },
  components: [
    {
      type: "cryptographic-asset",
      name: "algorithm-name",
      "bom-ref": "asset-one",
      cryptoProperties: { assetType: "algorithm" },
      properties: [{ name: "quantakrypto:posture", value: "post-quantum" }],
    },
  ],
};
const bytes = (obj: unknown) => Buffer.from(JSON.stringify(obj));

test("npm v2/v3 aliases, scopes and hoisted transitive releases retain independent locations", () => {
  for (const lockfileVersion of [2, 3]) {
    const report = inventory({ ...lock, lockfileVersion });
    assert.deepEqual(
      report.packages.map((p) => p.purl),
      [first, second],
    );
    assert.deepEqual(report.packages[0].occurrences, [
      { location: "node_modules/alias", relationship: "direct" },
    ]);
    assert.deepEqual(report.packages[1].occurrences, [
      { location: "node_modules/alias/node_modules/second", relationship: "transitive" },
      { location: "node_modules/second", relationship: "transitive" },
    ]);
    assert.ok(
      report.packages.every((p) => p.lookupEligible && p.status === "unknown" && !p.assets.length),
    );
    assert.equal(report.unresolved.length, 3);
  }
});

test("private, missing registry, or non-public occurrences keep the entire PURL local", () => {
  for (const change of [
    { private: true },
    { resolved: "https://internal.invalid/second" },
    { resolved: "https://registry.npmjs.org/another/-/another-2.0.0.tgz" },
    { resolved: undefined },
  ]) {
    const input = {
      ...lock,
      packages: { ...lock.packages, "node_modules/second": { ...sub, ...change } },
    };
    assert.equal(inventory(input).packages[1].lookupEligible, false);
  }
});

test("SBOM traversal handles nested components and cycles without inventing reachability", () => {
  const input = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    metadata: { component: { "bom-ref": "application" } },
    components: [
      { "bom-ref": "one", purl: first, components: [{ "bom-ref": "two", purl: second }] },
      { "bom-ref": "three", purl: "pkg:pypi/example@2.0.1" },
      { "bom-ref": "mismatch", purl: second, version: "1.0.0" },
      { name: "unversioned", type: "library" },
      ...cbom.components,
    ],
    dependencies: [
      { ref: "application", dependsOn: ["one"] },
      { ref: "one", dependsOn: ["two"] },
      { ref: "two", dependsOn: ["one"] },
    ],
  };
  const report = inventory(input);
  assert.deepEqual(
    report.packages.map((p) => p.occurrences[0].relationship),
    ["direct", "transitive", "unknown"],
  );
  assert.deepEqual(
    report.unresolved.map((u) => u.location),
    ["mismatch", "components[3]"],
  );
  assert.throws(
    () => inventory({ ...input, components: [...input.components, { "bom-ref": "two" }] }),
    /duplicate/,
  );
});

test("local evidence binds exact bytes and subject, preserving unknowns and distinct releases", () => {
  const raw = bytes(cbom);
  const report = inventory([second, "pkg:npm/second@3.0.0"], [raw]);
  const [match, other] = report.packages;
  assert.deepEqual(match.evidence, {
    kind: "local-cbom",
    input: 1,
    sha256: createHash("sha256").update(raw).digest("hex"),
    serialNumber: cbom.serialNumber,
  });
  assert.deepEqual(match.assets, [
    { type: "algorithm", name: "algorithm-name", posture: "post-quantum", ref: "asset-one" },
  ]);
  assert.equal(match.status, "detected");
  assert.equal(other.status, "unknown");
  const empty = inventory([second], [bytes({ ...cbom, components: [] })]).packages[0];
  assert.equal(empty.status, "unknown");
  assert.equal(empty.reason, "no-assets-reported");
  assert.throws(() => inventory([second], [raw, raw]), /duplicate/);
  assert.throws(
    () =>
      inventory(
        [second],
        [bytes({ ...cbom, components: [...cbom.components, ...cbom.components] })],
      ),
    /duplicate/,
  );
  assert.throws(
    () =>
      inventory(
        [second],
        [bytes({ ...cbom, metadata: { component: { purl: second, name: "other" } } })],
      ),
    /exact/,
  );
  assert.throws(() => inventory([first], [raw]), /match/);
  assert.throws(
    () =>
      inventory(
        [second],
        [bytes({ ...cbom, metadata: { component: { purl: second, version: "other" } } })],
      ),
    /exact/,
  );
  assert.throws(
    () => inventory([second], [bytes({ ...cbom, components: [{ type: "library" }] })]),
    /only cryptographic/,
  );
  assert.throws(() => inventory([second], [bytes({ ...cbom, specVersion: "1.5" })]), /1.6/);
  assert.throws(
    () => inventory([second], [Buffer.from('{"metadata":{},"metadata":{}}')]),
    /duplicate/,
  );
});

test("only exact supported PURLs are record keys", () => {
  const invalid = [
    "pkg:npm/example@latest",
    "pkg:npm/example@^1.0.0",
    "pkg:npm/example@1.0",
    "pkg:npm/example@1.0.0#path",
    "pkg:npm/example@1.0.0?repository_url=x",
    "pkg:pypi/abc@1.x",
    "pkg:pypi/example",
    "pkg:npm/../other@1.0.0",
  ];
  const releases = [
    first,
    second,
    "pkg:maven/group/artifact@2.3",
    "pkg:pypi/item@2.4.0",
    "pkg:cargo/item@1.0.0",
    "pkg:golang/example.org/test@v1.2.3",
    "pkg:nuget/item@3.0.0",
  ];
  const report = inventory([...invalid, ...releases]);
  assert.deepEqual(
    report.packages.map((p) => p.purl),
    releases.sort(),
  );
  assert.equal(report.unresolved.length, invalid.length);
  assert.throws(() => inventory({ lockfileVersion: 1, dependencies: {} }), /v2 or v3/);
});
