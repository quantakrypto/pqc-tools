import assert from "node:assert/strict";
import { test } from "node:test";
import { buildDependencyInventory } from "@quantakrypto/core";
import { lookupOpenCbom } from "../src/opencbom.js";

const approved = "pkg:npm/public-demo@1.2.3";
const other = "pkg:npm/not-approved@2.4.6";
const row = {
  purl: approved,
  found: true,
  version: "1.2.3",
  scannedVersion: "1.2.3",
  exactVersion: true,
  analysis: "evidence-found",
  versionMatch: "exact",
  detection: "crypto_detected",
  quantumVulnerable: ["RSA", "RSA"],
  postQuantum: ["ML-KEM"],
  scanner: "fixture",
  scannedAt: "2026-09-27",
  analysisCoverage: "partial",
  cbom: "https://external.invalid/ignored",
};
const inventory = buildDependencyInventory([approved, other]);

test("only explicitly approved PURLs leave the CLI in a single bounded request", async () => {
  let calls = 0;
  const result = await lookupOpenCbom(inventory, [approved, approved], async (url, opts) => {
    calls++;
    assert.equal(url, "https://opencbom.com/api/v1/lookup");
    assert.equal(opts?.redirect, "error");
    assert.equal(opts?.credentials, "omit");
    assert.equal(opts?.method, "POST");
    assert.ok(opts?.signal instanceof AbortSignal);
    assert.deepEqual(JSON.parse(String(opts?.body)), { purls: [approved] });
    return Response.json({ count: 1, results: [row] });
  });
  assert.equal(calls, 1);
  assert.equal(result.lookup.complete, true);
  assert.equal(result.lookup.license, "CC BY 4.0");
  assert.equal(result.lookup.provider, "OpenCBOM");
  assert.match(result.lookup.sha256!, /^[a-f0-9]{64}$/);
  const match = result.packages.find((p) => p.purl === approved)!;
  assert.deepEqual(
    match.assets.map((a) => [a.name, a.posture]),
    [
      ["RSA", "quantum-vulnerable"],
      ["ML-KEM", "post-quantum"],
    ],
  );
  assert.deepEqual(match.evidence, {
    kind: "opencbom",
    scanner: "fixture",
    scannedVersion: "1.2.3",
    scannedAt: "2026-09-27",
    analysisCoverage: "partial",
  });
  assert.equal(result.packages.find((p) => p.purl === other)?.reason, "no-record");
  assert.ok(inventory.packages.every((p) => p.status === "unknown"));
});

test("unknowns stay unknown across adjacent releases, unassessed source and empty categories", async () => {
  for (const [patch, expected] of [
    [{ exactVersion: false }, "version-mismatch"],
    [{ scannedVersion: "1.2.4" }, "version-mismatch"],
    [{ version: "1.2.4" }, "version-mismatch"],
    [{ versionMatch: "version_unavailable" }, "version-mismatch"],
    [{ found: false, analysis: "no-public-source" }, "no-public-source"],
    [{ analysis: "none-found", detection: "nothing_detected" }, "none-found"],
    [{ analysis: "not-analysed", detection: "not_assessed" }, "not-analysed"],
    [{ quantumVulnerable: [], postQuantum: [] }, "no-classified-algorithms"],
  ] as const) {
    const result = await lookupOpenCbom(inventory, [approved], async () =>
      Response.json({ results: [{ ...row, ...patch }] }),
    );
    const match = result.packages.find((p) => p.purl === approved)!;
    assert.equal(match.reason, expected);
    assert.equal(match.status, "unknown");
    assert.deepEqual(match.assets, []);
  }
});

test("reject private installs, missing matches, unknown ecosystems, duplicate evidence and oversized batches before transport", async () => {
  const privateLock = buildDependencyInventory({
    lockfileVersion: 3,
    packages: {
      "node_modules/public-demo": {
        version: "1.2.3",
        resolved: "https://internal.invalid/package",
      },
    },
  });
  const local = buildDependencyInventory(
    [approved],
    [
      Buffer.from(
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          metadata: { component: { purl: approved } },
          components: [],
        }),
      ),
    ],
  );
  const many = Array.from({ length: 101 }, (_, i) => "pkg:npm/fake-" + i + "@1.0.0");
  let calls = 0;
  const request = async () => {
    calls++;
    return Response.json({});
  };
  for (const [items, approval] of [
    [inventory, []],
    [privateLock, [approved]],
    [local, [approved]],
    [inventory, [approved, "pkg:npm/missing@1.0.0"]],
    [buildDependencyInventory(["pkg:generic/example@1.0"]), ["pkg:generic/example@1.0"]],
    [buildDependencyInventory(many), many],
  ] as const)
    await assert.rejects(lookupOpenCbom(items, approval, request));
  assert.equal(calls, 0);
});

test("failed or malformed responses retain unknowns and surface incomplete lookup", async () => {
  for (const request of [
    async () => {
      throw new Error("offline");
    },
    async () => new Response(null, { status: 302 }),
    async () => new Response(null, { status: 503 }),
    async () => new Response("x".repeat(2_097_153)),
    async () => new Response("{}", { headers: { "content-length": "99999999" } }),
    async () => new Response('{"results":[],"results":[]}'),
    async () => Response.json({ results: [row], truncated: "yes" }),
    async () => Response.json({ results: [row, row] }),
    async () => Response.json({ results: [{ ...row, purl: other }] }),
    async () => Response.json({ results: [{ ...row, quantumVulnerable: [1] }] }),
    async () => Response.json({ results: [{ ...row, detection: "not_assessed" }] }),
    async () =>
      Response.json({ results: [{ purl: approved, found: false, analysis: "lookup-failed" }] }),
  ]) {
    const result = await lookupOpenCbom(inventory, [approved], request);
    assert.equal(result.lookup.complete, false);
    assert.equal(result.packages.find((p) => p.purl === approved)?.reason, "lookup-failed");
    assert.equal(result.packages.find((p) => p.purl === other)?.reason, "no-record");
  }
});
