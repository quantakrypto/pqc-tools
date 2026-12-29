import assert from "node:assert/strict";
import { test } from "node:test";
import { detectFile, detectors } from "../src/scan.js";

function scan(content: string) {
  return detectFile("receipt.c", content, detectors, {
    source: true,
    config: false,
    deps: false,
  }).filter((f) => f.ruleId === "c-evp-keygen" || f.ruleId === "c-evp-sign");
}

const generate = `
  EVP_PKEY *generated = NULL;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
  if (!ctx) return NULL;
  if (EVP_PKEY_keygen_init(ctx) > 0) {
    EVP_PKEY_keygen(ctx, &generated);
  }
  EVP_PKEY_CTX_free(ctx);`;
const sign = `
  if (signer == NULL) return 0;
  int ok = EVP_DigestSignInit(digest, NULL, EVP_sha384(), NULL, signer)
           && EVP_DigestSign(digest, signature, size, data, len);
  EVP_PKEY_free(signer);
  return ok;`;
const viaFactory = `
static EVP_PKEY *build(int variant) {
  ${generate}
  return generated;
}
int receipt(EVP_MD_CTX *digest) {
  EVP_PKEY *signer = build(2);
  ${sign}
}`;
const local = `int receipt(EVP_MD_CTX *digest) { ${generate} ${sign.replaceAll("signer", "generated")} }`;

test("C infers ECDSA only from a generated EC key reaching signing, preserving every existing call site", () => {
  for (const code of [local, viaFactory, viaFactory.replaceAll("signer", "generated")]) {
    const hits = scan(code);
    assert.deepEqual(
      hits.map((f) => f.ruleId),
      ["c-evp-keygen", "c-evp-sign", "c-evp-sign"],
    );
    for (const f of hits) {
      assert.equal(f.algorithm, "ECDSA");
      assert.equal(f.category, "signature");
      assert.equal(f.confidence, "medium");
      assert.equal(f.hndl, false);
      assert.match(f.message, /infer/i);
      assert.doesNotMatch(f.message, /secp256k1/i);
    }
  }
});

test("C keeps unrelated, ambiguous, reassigned or escaping keys and contexts unresolved", () => {
  for (const code of [
    viaFactory.replace("static ", ""),
    "#define EVP_PKEY_EC OTHER\n" + viaFactory,
    viaFactory.replace("if (!ctx)", 'EVP_PKEY_CTX_set_group_name(ctx, "SM2"); if (!ctx)'),
    viaFactory + "void other(void){ build(3); }",
    viaFactory.replace("return generated", "if (flag) return other; return generated"),
    viaFactory.replace("return generated", "return other"),
    viaFactory.replace("return generated", "replace(&generated); return generated"),
    viaFactory.replace("&generated", "&something"),
    viaFactory.replace("keygen(ctx,", "keygen(other,"),
    viaFactory.replace("if (!ctx)", "ctx=other; if (!ctx)"),
    viaFactory.replace("if (!ctx)", "replace(&ctx); if (!ctx)"),
    viaFactory.replace(
      "if (!ctx)",
      "EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_sm2); if (!ctx)",
    ),
    viaFactory.replace("int ok", "signer=other; int ok"),
    viaFactory.replace("int ok", "EVP_PKEY_CTX_new(signer,NULL); int ok"),
    viaFactory.replace("int ok", "if (changed) { replace(&signer); } int ok"),
    viaFactory.replace("int ok", "EVP_PKEY *copy=signer; int ok"),
    viaFactory.replace("NULL, signer)", "NULL, other)"),
    viaFactory.replace("EVP_PKEY_EC", "choose()"),
    viaFactory.replace("EVP_PKEY_EC", "EVP_PKEY_EC /* only an example */ ? first : second"),
    viaFactory.replace("int ok", "/* int ok").replace("EVP_PKEY_free", "*/ EVP_PKEY_free"),
    viaFactory
      .replace(
        "int ok",
        'const char *doc="EVP_DigestSignInit(digest,NULL,NULL,NULL,signer)"; int ok',
      )
      .replace("NULL, signer)", "NULL, other)"),
  ]) {
    const hits = scan(code);
    assert.equal(hits[0]?.ruleId, "c-evp-keygen");
    assert.ok(hits[0]?.hndl);
    assert.ok(
      hits.every((f) => f.algorithm === "unknown"),
      code,
    );
  }
});

test("C infers only the signing operations on the resolved digest context", () => {
  const hits = scan(viaFactory.replace("EVP_DigestSign(digest", "EVP_DigestSign(other"));
  assert.deepEqual(
    hits.map((f) => f.algorithm),
    ["ECDSA", "ECDSA", "unknown"],
  );
});
