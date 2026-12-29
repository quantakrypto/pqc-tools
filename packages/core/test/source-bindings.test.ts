import assert from "node:assert/strict";
import { test } from "node:test";
import { defaultRegistry, detectFile, detectors } from "../src/index.js";

const rules = new Set(defaultRegistry.ruleCatalog().map((rule) => rule.id));
function run(file: string, ...lines: string[]) {
  const findings = detectFile(file, lines.join("\n"), detectors, {
    source: true,
    config: true,
    deps: false,
  });
  for (const f of findings) assert.ok(rules.has(f.ruleId), f.ruleId);
  return findings.sort((a, b) => a.location.line - b.location.line);
}

test("Go resolves dot and renamed packages at call sites, including line breaks", () => {
  const found = run(
    "keys.go",
    "import (",
    '  . "crypto/ecdsa"',
    '  pk "crypto/rsa"',
    '  verify "crypto/ed25519"',
    '  mont "github.com/cloudflare/circl/dh/x448"',
    '  "github.com/decred/dcrd/dcrec/secp256k1/v4"',
    ")",
    "GenerateKey(curve,entropy)",
    "pk.",
    "  EncryptOAEP(hash,random,pub,msg,label)",
    "verify.Verify(pub,msg,sig)",
    "mont.Shared(&secret,&peer,&priv)",
    "secp256k1.GeneratePrivateKey()",
  );
  assert.deepEqual(
    found.map((f) => [f.ruleId, f.location.line, f.hndl]),
    [
      ["go-ecdsa", 8, false],
      ["go-rsa-encrypt", 9, true],
      ["go-ed25519-verify", 11, false],
      ["go-x448", 12, true],
      ["go-secp256k1", 13, true],
    ],
  );
  assert.equal(found[1].location.endLine, 10);
});

test("Go ignores ambiguous bare calls, unrelated packages and inactive imports", () => {
  assert.deepEqual(
    run(
      "keys.go",
      "import (",
      '  . "crypto/ed25519"',
      '  . "crypto/ecdsa"',
      '  rsa "example.com/printer"',
      '  _ "crypto/dsa"',
      "  /*",
      '  pk "crypto/rsa"',
      '  "github.com/cloudflare/circl/dh/x448"',
      "  */",
      ")",
      "pk.GenerateKey(r, bits)",
      "x448.KeyGen(&pub,&priv)",
      "rsa.GenerateKey(r,bits)",
      "GenerateKey(r)",
      "other.Sign(input)",
      "other().",
      "  Sign(input)",
      'text := "ecdh.X25519()"',
    ),
    [],
  );
});

test("Go associates standalone aliases with the imported provider once", () => {
  assert.deepEqual(
    run("a.go", 'import dh "crypto/ecdh"', "dh.P256()", "ecdh.X25519()").map((f) => f.algorithm),
    ["ECDH"],
  );
  assert.deepEqual(run("b.go", "dh.P256()"), []);
});

test("C# distinguishes aliases of factories, providers and BouncyCastle signers", () => {
  const found = run(
    "Keys.cs",
    "using PublicKey = global::System.Security.Cryptography.RSA;",
    "using Signer = System.Security.Cryptography.DSACryptoServiceProvider;",
    "using Org.BouncyCastle.Crypto.Signers;",
    "using var key = PublicKey.Create(bits);",
    "var dsa = new Signer();",
    "var ec = new ECDsaSigner();",
    "var agreement = System.Security.Cryptography.ECDiffieHellman.Create();",
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.location.line]),
    [
      ["RSA", 4],
      ["DSA", 5],
      ["ECDSA", 6],
      ["ECDH", 7],
    ],
  );
});

test("C# ignores non-crypto types that share a name and imports in prose", () => {
  assert.deepEqual(
    run(
      "Example.cs",
      "using RSA = Example.Custom.RSA;",
      "// using Key = System.Security.Cryptography.RSA;",
      'var docs = "using Org.BouncyCastle.Crypto.Signers;";',
      "RSA.Create(); Key.Create(); Other.RSA.Create(); new ECDsaSigner();",
      'var help = "new RSACryptoServiceProvider()";',
    ),
    [],
  );
});

test("JCA resolves constants and distinct branches, retaining the real factory location", () => {
  const found = run(
    "Keys.java",
    'static final String alg = "SHA256" + "withDSA";',
    'final String choice = useEc ? "ECDH" : "D" + "H";',
    "Signature.getInstance(alg, provider);",
    "KeyAgreement",
    "   .getInstance(choice);",
    'ECNamedCurveTable.getParameterSpec("secp256k1");',
    'KeyAgreement.getInstance("X448");',
    "new X448Agreement();",
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.location.line]),
    [
      ["DSA", 3],
      ["ECDH", 4],
      ["DH", 4],
      ["ECDH", 6],
      ["X448", 7],
      ["X448", 8],
    ],
  );
  assert.equal(found[1].confidence, "medium");
  assert.equal(found[1].location.endLine, 5);
  assert.equal(found[3].ruleId, "java-ec-parameters");
});

test("JCA excludes PQ signature names, mutable values and ambiguous bindings", () => {
  assert.deepEqual(
    run(
      "Keys.java",
      'Signature.getInstance("ML-DSA-65"); Signature.getInstance("SLHDSA");',
      'KeyPairGenerator.getInstance("MLDSA");',
      'final String pq = "SLH-DSA-SHA2-128f"; Signature.getInstance(pq);',
      '// final String example = "RSA";',
      'String mutable = "ECDH";',
      'final String same = "RSA"; final String same = "AES";',
      "Signature.getInstance(example); KeyAgreement.getInstance(mutable);",
      "Signature.getInstance(same); Signature.getInstance(unresolved());",
      'String help = "new ECDSASigner()";',
    ),
    [],
  );
});

test("Kotlin folds literal selectors once and does not execute dynamic expressions", () => {
  const found = run(
    "Keys.kt",
    'val algorithm: String = "Ed" + "448"',
    "fun curve(): String = when (suite) {",
    '  "mobile" -> "X25519"',
    '  else -> "X25519"',
    "}",
    "KeyPairGenerator.getInstance(algorithm)",
    "KeyAgreement.getInstance(curve())",
    'val dynamic = "RSA" + getSuffix()',
    "Signature.getInstance(dynamic)",
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.location.line]),
    [
      ["EdDSA", 6],
      ["X25519", 7],
    ],
  );
});

test("Rust identifies actual signature and agreement calls through braced imports", () => {
  const found = run(
    "keys.rs",
    "use ring::agreement::{ECDH_P384, EphemeralPrivateKey as Key};",
    "use secp256k1::{Secp256k1 as Context, SecretKey};",
    "let private = Key::generate(&ECDH_P384, &rng);",
    "let context = Context::new();",
    "context.verify_ecdsa(&msg, &sig, &key);",
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.location.line]),
    [
      ["ECDH", 3],
      ["ECDSA", 5],
    ],
  );
});

test("Rust ignores unrelated types and inactive bindings", () => {
  assert.deepEqual(
    run(
      "keys.rs",
      "// use ring::agreement::EphemeralPrivateKey;",
      "use local::{Secp256k1, EphemeralPrivateKey};",
      "use ed25519_dalek::{ /* SigningKey as Hidden, */ PublicKey };",
      'let example = "use x25519_dalek::{StaticSecret as Alias};";',
      "let private = EphemeralPrivateKey::generate(&ECDH_P256, &rng);",
      "Hidden::new(); Alias::new(); ctx.verify_ecdsa(&msg,&sig,&pubkey);",
    ),
    [],
  );
});

test("Node identifies one-shot signatures over multiple lines and renamed calls", () => {
  const found = run(
    "key.ts",
    'import { sign as signReceipt } from "node:crypto";',
    'const {verify: check} = require("crypto");',
    "crypto",
    "  .verify(null, msg, key, sig);",
    "signReceipt(null,msg,key);",
    "check(null,msg,key,sig);",
  );
  assert.deepEqual(
    found.map((f) => [f.ruleId, f.location.line]),
    [3, 5, 6].map((n) => ["node-crypto-sign-oneshot", n]),
  );
});

test("Node ignores quoted calls, type-only imports, unrelated modules and methods", () => {
  assert.deepEqual(
    run(
      "example.ts",
      'import {generateKeyPairSync as make} from "local-library";',
      'import type {createECDH as Key} from "crypto";',
      'import {type createECDH as Type, createECDH as real} from "crypto";',
      'const {createDiffieHellman: start} = require("third-party");',
      '// import {createECDH as setup} from "node:crypto";',
      "const help = \"createSign() createECDH() import {createECDH as create} from 'crypto';\";",
      'make("rsa"); start(); setup(); Key(); Type(); create();',
      "other.real(); other . sign(null,msg,key); recreateSign();",
    ),
    [],
  );
});

test("Ruby associates EC instance keys across methods and leaves mixed-use keys conservative", () => {
  const found = run(
    "payment.rb",
    "class Signer",
    "  def initialize",
    '    @key = OpenSSL::PKey::EC.generate("prime256v1")',
    "  end",
    "  def sign(msg)",
    "    @key.sign(digest, msg)",
    "  end",
    "end",
    "class Transport",
    "  @key.verify(sig, msg)",
    '  key = OpenSSL::PKey::EC.generate("prime256v1")',
    "  key.derive(peer)",
    "  key.verify(digest,sig,msg)",
    "end",
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.location.line, f.hndl]),
    [
      ["ECDSA", 3, false],
      ["ECDSA", 6, false],
      ["ECDH", 11, true],
      ["ECDSA", 13, false],
    ],
  );
});

test("Ruby invalidates reassigned variables and ignores examples", () => {
  const found = run(
    "key.rb",
    "key = OpenSSL::PKey::EC.new(pem)",
    "# key.sign(digest,msg)",
    'help = "key.verify(digest,sig,msg)"',
    "key = get_external_key()",
    "key.sign(digest,msg)",
  );
  assert.deepEqual(
    found.map((f) => f.ruleId),
    ["ruby-ec"],
  );
});

test("PEM markers need a body in adjacent C string literals", () => {
  const header = '"-----BEGIN PUBLIC KEY-----\\n"';
  assert.deepEqual(
    run("keys.h", header, '  "ABCDEFGHABCDEFGHABCDEFGH\\n"').map((f) => f.ruleId),
    ["pem-public-key"],
  );
  assert.deepEqual(run("keys.h", header, '  "no payload"'), []);
});
