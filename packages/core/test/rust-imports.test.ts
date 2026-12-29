import { test } from "node:test";
import assert from "node:assert/strict";
import { rustDetector } from "../src/detectors/rust.js";
const run = (content: string) => rustDetector.detect({ file: "lib.rs", content });

test("braced Rust signing imports refine the existing call without duplicating it", () => {
  for (const [path, algorithm] of [
    ["ed25519_dalek", "EdDSA"],
    ["p256::ecdsa", "ECDSA"],
    ["p384::ecdsa", "ECDSA"],
    ["k256::ecdsa", "ECDSA"],
  ]) {
    const matches = run(
      `use ${path}::{Signature, SigningKey, VerifyingKey};\nlet k = SigningKey::random(rng);`,
    );
    assert.deepEqual(
      matches.map((f) => [f.ruleId, f.algorithm, f.location.line]),
      [["rust-signingkey-bare", algorithm, 2]],
    );
  }
});
test("ambiguous, shadowed or inactive imports do not assign a family to bare constructors", () => {
  for (const preamble of [
    "// use ed25519_dalek::{SigningKey};",
    'let doc="use ed25519_dalek::{SigningKey};";',
    "use ed25519_dalek::{SigningKey as Key};",
    "use p256::ecdsa::{SigningKey}; use ed25519_dalek::{SigningKey};",
    "use ed25519_dalek::{SigningKey}; struct SigningKey;",
    "mod other { use ed25519_dalek::{SigningKey}; }",
  ]) {
    const found = run(preamble + "\nlet key=SigningKey::generate(rng);");
    assert.equal(found.find((f) => f.ruleId === "rust-signingkey-bare")?.algorithm, "unknown");
  }
});
