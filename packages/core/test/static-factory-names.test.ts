import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { defaultRegistry, detectFile, detectors } from "../src/index.js";

const catalog = new Set(defaultRegistry.ruleCatalog().map((r) => r.id));

function scan(file: string, source: string) {
  const findings = detectFile(file, source, detectors, {
    source: true,
    config: false,
    deps: false,
  });
  for (const f of findings) assert.ok(catalog.has(f.ruleId), f.ruleId);
  return findings.sort((a, b) => a.location.line - b.location.line);
}

function recall(file: string) {
  const content = readFileSync(new URL("./benchmark/recall/" + file, import.meta.url), "utf8");
  return scan(file, content).map((f) => [
    f.algorithm,
    f.location.line,
    f.location.endLine,
    f.confidence,
  ]);
}

test("JCA findings stay on the generator or factory, once per possible family", () => {
  assert.deepEqual(recall("java/EcdsaTransactionVerifier.java"), [
    ["ECDSA", 16, undefined, "medium"],
    ["ECDSA", 22, undefined, "high"],
  ]);
  assert.deepEqual(recall("java/KeyBrokerFactory.java"), [
    ["RSA", 20, 22, "medium"],
    ["ECDH", 30, 31, "medium"],
    ["DH", 30, 31, "medium"],
  ]);
});

test("Ruby's frozen table resolves each named constructor at its original call site", () => {
  assert.deepEqual(recall("ruby/crypto_factory.rb"), [
    ["DSA", 22, 24, "medium"],
    ["X448", 30, undefined, "medium"],
  ]);
});

test("Java resolves literal builder chains only for their adjacent factory call", () => {
  const chain = 'String id = new StringBuilder("Ed").append("448").toString();';
  const call = "return Signature.getInstance(id.toLowerCase(Locale.ROOT), provider);";
  const [f] = scan("Example.java", chain + "\n" + call);
  assert.equal(f.algorithm, "EdDSA");
  assert.equal(f.location.column, 8);
  assert.equal(f.location.line, 2);
  for (const source of [
    chain.replace('"448"', "configured") + call,
    chain.replace(".toString()", ".reverse().toString()") + call,
    chain + "id = fromConfig();" + call,
    chain + "} Object f() {" + call,
    chain + call.replace("Locale.ROOT", "getLocale()"),
    chain.replace('"448"', '"' + "x".repeat(1024) + '"') + call,
    "// " + chain + "\n" + call,
    'String id = new StringBuilder().append("ML-").append("DSA").toString();' + call,
  ])
    assert.deepEqual(scan("X.java", source), [], source);
});

const generator =
  'KeyPairGenerator keys = KeyPairGenerator.getInstance("EC");\nkeys.initialize(new ECGenParameterSpec("secp256r1"));';
const signing =
  'Signature s = Signature.getInstance("SHA256withECDSA");\ns.initSign(priv); return s.sign();';
const dedicated = "class ReceiptSigner {\n" + generator + "\n" + signing + "\n}";

test("An inferred EC signing purpose is qualified and keeps the original generator rule", () => {
  const [key, sig] = scan("Signer.java", dedicated);
  assert.equal(key.ruleId, "java-ec-keygen");
  assert.equal(key.algorithm, "ECDSA");
  assert.equal(key.confidence, "medium");
  assert.equal(key.category, "signature");
  assert.match(key.message, /infer/i);
  assert.equal(sig.ruleId, "java-ecdsa-sign");
});

test("An EC generator stays agreement-capable in mixed, ambiguous and unrelated contexts", () => {
  for (const source of [
    dedicated.replace("ReceiptSigner", "GeneralKeys"),
    dedicated.replace("keys.initialize", "other.initialize"),
    dedicated.replace("s.initSign", "other.initSign"),
    dedicated.replace(signing, "/* " + signing + " */"),
    dedicated.replace(signing, 'Signature s = Signature.getInstance("SHA256withECDSA");'),
    dedicated.replace(signing, 'KeyAgreement a=KeyAgreement.getInstance("ECDH");\n' + signing),
    dedicated.replace(signing, "a.generateSecret();\n" + signing),
    dedicated.replace(signing, "}\nclass UnrelatedSigner { " + signing),
    dedicated.replace(signing, generator.replaceAll("keys", "more") + "\n" + signing),
  ]) {
    const findings = scan("Mixed.java", source);
    const keys = findings.filter((f) => f.ruleId === "java-ec-keygen");
    assert.ok(keys.length);
    assert.ok(
      keys.every((f) => f.algorithm === "ECDH" && f.hndl),
      source,
    );
    if (source.includes("KeyAgreement.getInstance"))
      assert.ok(findings.some((f) => f.ruleId === "java-ecdh" && f.hndl));
  }
});

const table = "FORMATS = { primary: %w[X 2 5 5 1 9], backup: %i[R S A] }.freeze";
const read = "kind = FORMATS.fetch(:primary).join";
const use = "OpenSSL::PKey.generate_key(kind)";

test("OpenSSL literal classes and frozen word arrays resolve without double-counting", () => {
  const found = scan(
    "key.rb",
    [
      table,
      read,
      use,
      "key_class = FORMATS.fetch(:backup).join()",
      "OpenSSL::PKey.const_get(key_class).new(bits)",
      'OpenSSL::PKey.generate_key("ED25519")',
      "OpenSSL::PKey.generate_key('X448')",
      "OpenSSL::PKey.const_get('DSA').new(2048)",
    ].join("\n"),
  );
  assert.deepEqual(
    found.map((f) => [f.algorithm, f.hndl, f.location.line]),
    [
      ["X25519", true, 3],
      ["RSA", true, 5],
      ["EdDSA", false, 6],
      ["X448", true, 7],
      ["DSA", false, 8],
    ],
  );
});

test("OpenSSL skips dynamic names, mutated values, prose and unrelated modules", () => {
  for (const lines of [
    [table.replace(".freeze", ""), read, use],
    [table.replace("%w", "%W"), read, use],
    [table.replace("backup:", "primary:"), read, use],
    [table, read.replace(":primary", "mode"), use],
    [table, read.replace(".join", '.join("-")'), use],
    [table, read, "kind = dynamic()", use],
    [table, read, "end", "def another()", use],
    [table, "module Other", read, use],
    ["module Other", table, "end", read, use],
    ["Other::" + table, read, use],
    [table, "FORMATS = configured()", read, use],
    [table, 'FORMATS.fetch(:primary) << "0"', read, use],
    [table, read, "Other::OpenSSL::PKey.generate_key(kind)"],
    [table, read, "# " + use],
    [table, read, '"' + use + '"'],
    [table, read, "'" + use + "'"],
    ["help = 'OpenSSL::PKey.generate_key(\"X448\")'"],
    ["# " + table, read, use],
    [table, "# " + read, use],
    [table, read, "OpenSSL::PKey.const_get(kind).new()"],
    ['OpenSSL::PKey.const_get("DSA")'],
    ['OpenSSL::PKey.generate_key("ML-DSA-65")'],
  ])
    assert.deepEqual(scan("factory.rb", lines.join("\n")), [], lines.join("\n"));
});
