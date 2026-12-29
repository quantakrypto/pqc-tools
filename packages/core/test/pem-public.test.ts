import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { pemDetector } from "../src/detectors/pem.js";
import { inventoryFile } from "../src/inventory-scan.js";

function keys(content: string) {
  return pemDetector
    .detect({ file: "keys.h", content })
    .filter((f) => f.ruleId === "pem-public-key");
}

test("typed public PEMs retain their families across raw, escaped and C string forms", () => {
  const ed = generateKeyPairSync("ed25519")
    .publicKey.export({ format: "pem", type: "spki" })
    .toString();
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey;
  const pkcs1 = rsa.export({ format: "pem", type: "pkcs1" }).toString();
  const spki = rsa.export({ format: "pem", type: "spki" }).toString();
  const x = generateKeyPairSync("x25519")
    .publicKey.export({ format: "pem", type: "spki" })
    .toString();
  const c = spki
    .trim()
    .split("\n")
    .map((line) => JSON.stringify(line + "\n"))
    .join("\n   ");
  assert.deepEqual(
    keys([ed, JSON.stringify(pkcs1), c, x].join("\n")).map((f) => f.algorithm),
    ["EdDSA", "RSA", "RSA", "X25519"],
  );
  assert.deepEqual(inventoryFile("keys.h", c), []);
});

test("broken, ambiguous or mismatched key data is never treated as algorithm proof", () => {
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" })
    .publicKey.export({ format: "pem", type: "spki" })
    .toString();
  const pub = generateKeyPairSync("ed25519")
    .publicKey.export({ format: "pem", type: "spki" })
    .toString();
  const broken = [
    ec,
    pub.replace(/\n./, "\n!"),
    pub.replace(/.{10}\n-----END/, "\n-----END"),
    pub.replace("END PUBLIC", "END RSA PUBLIC"),
    pub.replace(/PUBLIC KEY/g, "RSA PUBLIC KEY"),
    pub.replace("\n-----END", "AAAA\n-----END"),
    pub.replace("\n-----END", "\n" + "A".repeat(30000) + "\n-----END"),
  ];
  for (const [i, content] of broken.entries()) {
    assert.equal(keys(content)[0]?.algorithm, "unknown", `case ${i}`);
    assert.deepEqual(inventoryFile("keys.h", content), []);
  }
  assert.deepEqual(
    keys(broken[2] + pub).map((f) => f.algorithm),
    ["unknown", "EdDSA"],
  );
});

const [major, minor] = process.versions.node.split(".").map(Number);
test(
  "a runtime-recognized PQC public key contributes an exact inventory asset without a classical marker",
  {
    skip:
      major < 24 || (major === 24 && minor < 8)
        ? "Native PQC key generation requires Node 24.8 or newer"
        : false,
  },
  () => {
    for (const name of ["ml-kem-768", "ml-dsa-65", "slh-dsa-sha2-128s"] as const) {
      const key = generateKeyPairSync(name)
        .publicKey.export({ format: "pem", type: "spki" })
        .toString();
      assert.deepEqual(keys(key), []);
      const expected = inventoryFile("keys.h", name);
      assert.equal(expected.length, 1);
      assert.deepEqual(inventoryFile("keys.h", key), expected);
      const [first] = inventoryFile("keys.h", name + "\n" + key);
      assert.equal(first.count, 2);
      assert.deepEqual(
        first.locations.map((l) => l.line),
        [1, 2],
      );
    }
  },
);
