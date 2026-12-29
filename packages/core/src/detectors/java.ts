/**
 * Source-code detector for classical, non-quantum-safe asymmetric cryptography
 * in Java / Kotlin (the JCA — Java Cryptography Architecture). Same lexical
 * strategy as the other language packs.
 *
 * The JCA funnels almost everything through a handful of factory methods keyed
 * by an ALGORITHM STRING: `KeyPairGenerator.getInstance("RSA")`,
 * `Signature.getInstance("SHA256withECDSA")`, `Cipher.getInstance("RSA/ECB/…")`,
 * `KeyAgreement.getInstance("ECDH")`. So detection here is two steps: match the
 * `<Factory>.getInstance("<alg>")` call, then classify the (factory, alg) pair
 * into a rule. Symmetric / hashing algorithms ("AES", "HmacSHA256", …) classify
 * to nothing and are ignored. A small set of BouncyCastle lightweight-API class
 * names (`new ECDSASigner()`, `new X25519Agreement()`, …) is matched directly.
 *
 * HNDL policy mirrors the other detectors: KEM / key agreement (RSA encryption,
 * (EC)DH, X25519/X448) is harvest-now-decrypt-later exposed (hndl:true);
 * signatures (RSA/ECDSA/DSA/EdDSA) are hndl:false but forgeable by a quantum
 * attacker. `KeyPairGenerator.getInstance("EC")` is ambiguous (an EC key feeds
 * both ECDSA and ECDH). Keep it key-exchange-capable unless a dedicated
 * signer/verifier provides specific evidence for a signing inference.
 */
import type { Detector, Finding, RuleMeta } from "../types.js";
import { codePosition } from "../comments.js";
import { JAVA_EXTENSIONS, eachMatch, findingFromRule, hasExtension } from "../detect-utils.js";
import { CWE_BROKEN_CRYPTO, CWE_CERT_VALIDATION, CWE_WEAK_STRENGTH } from "../cwe.js";

/* -------------------------------------------------------------------------- */
/* Regexes                                                                    */
/* -------------------------------------------------------------------------- */

// <Factory>.getInstance("<alg>") — the JCA entry points that carry asymmetric
// algorithms. KeyGenerator/MessageDigest/Mac are intentionally excluded (they
// are symmetric / hashing only).
const RE_JAVA_GETINSTANCE =
  /\b(KeyPairGenerator|Signature|Cipher|KeyAgreement|KeyFactory)\s*\.\s*getInstance\s*\(\s*(?:"([^"\r\n]+)"|([a-zA-Z_]\w*)(?:(\s*\(\s*\))|\s*\.\s*to(?:Upper|Lower)Case\s*\(\s*(?:Locale\.ROOT\s*)?\))?)(?=\s*[,)]|$)/g;

// Accept a string constructed entirely in the statement immediately preceding
// the factory. Never follow a mutable builder across statements or blocks.
function precedingBuilder(
  content: string,
  call: number,
  name: string,
  isCode: (offset: number) => boolean,
): string | undefined {
  const start = Math.max(0, call - 1024);
  const declaration =
    /\bString\s+(\w+)\s*=\s*(new\s+StringBuilder\s*\([^;{}]{1,512});\s*(?:return\s+|(?:\w+\s+)?\w+\s*=\s*)?$/.exec(
      content.slice(start, call),
    );
  if (!declaration || declaration[1] !== name || !isCode(start + declaration.index)) return;
  const expression = declaration[2];
  if (
    !/^new\s+StringBuilder\s*\(\s*(?:"[\w./-]*"\s*)?\)(?:\s*\.\s*append\s*\(\s*"[\w./-]+"\s*\))*\s*\.\s*toString\s*\(\s*\)\s*$/.test(
      expression,
    )
  )
    return;
  return [...expression.matchAll(/"([^"]*)"/g)].map((m) => m[1]).join("");
}

// A curve alone says nothing about signature vs agreement. Restrict the
// inference to a single-purpose class, one generator configured through its
// own receiver, and an initialized ECDSA signature. Mixed contexts retain
// the conservative default. No additional finding is generated.
function signingGenerator(
  content: string,
  isCode: (position: number) => boolean,
): number | undefined {
  if (content.length > 32768 || !content.includes("ECGenParameterSpec")) return;
  if (
    /\b\w*(?:Agreement|ECDH|ECIES|Exchange|SharedSecret|generateSecret|doPhase|derive|encrypt|decrypt)\w*\b/i.test(
      content,
    )
  )
    return;
  const types = [...content.matchAll(/\b(?:class|record|enum|interface)\s+(\w+)/g)].filter((m) =>
    isCode(m.index),
  );
  if (types.length !== 1 || !/(?:ECDSA|Signer$|Verifier$|Signatures?$)/i.test(types[0][1])) return;
  const factories = [
    ...content.matchAll(/\b(?:KeyPairGenerator|Signature)\s*\.\s*getInstance\s*\(/g),
  ].filter((m) => isCode(m.index));
  if (factories.length !== 2 || factories.some((m) => m.index < types[0].index)) return;
  const generator =
    /\b(?:KeyPairGenerator|var)\s+(\w+)\s*=\s*(KeyPairGenerator\s*\.\s*getInstance\s*\(\s*"EC"\s*\)\s*;\s*\1\s*\.\s*initialize\s*\(\s*new\s+ECGenParameterSpec\s*\(\s*"[\w.-]{1,64}"\s*\)\s*\))/.exec(
      content,
    );
  if (!generator || !isCode(generator.index)) return;
  const signature =
    /\b(?:Signature|var)\s+(\w+)\s*=\s*Signature\s*\.\s*getInstance\s*\(\s*"(?:[\w-]+with)?ECDSA"\s*\)\s*;\s*\1\s*\.\s*init(?:Sign|Verify)\s*\(/.exec(
      content,
    );
  if (!signature || !isCode(signature.index)) return;
  return generator.index + generator[0].length - generator[2].length;
}

// Accept only literal fragments. No interpolation, method execution, or
// speculative variable expansion. Keep alternatives at the same call site.
function literalAlgorithm(expr: string): string | undefined {
  const parts = expr.split("+").map((p) => p.trim());
  if (!parts.every((p) => /^"[\w./-]+"$/.test(p))) return;
  return parts.map((p) => p.slice(1, -1)).join("");
}

function jcaBindings(content: string, isCode: (position: number) => boolean) {
  const bindings = new Map<string, string[]>();
  function bind(name: string, expressions: string[]) {
    const names = new Set<string>();
    for (const expr of expressions) {
      const alg = literalAlgorithm(expr);
      if (!alg) {
        names.clear();
        break;
      }
      names.add(alg);
    }
    // A name declared more than once may refer to distinct lexical scopes.
    bindings.set(name, bindings.has(name) ? [] : [...names]);
  }
  const declarations =
    /\b(?:final\s+String\s+(\w+)\s*=\s*([^;{}]{1,512});|val\s+(\w+)(?:\s*:\s*String)?\s*=\s*([^\r\n;{}]{1,512}))/g;
  for (const m of content.matchAll(declarations)) {
    if (!isCode(m.index)) continue;
    const expression = m[2] ?? m[4];
    const branches = /^\s*!?\w+\s*\?([^?:]+):([^?:]+)$/.exec(expression);
    bind(m[1] ?? m[3], branches ? [branches[1], branches[2]] : [expression]);
  }
  // Kotlin expression-bodied selectors. Accept a closed set of simple arms
  // including a fallback, with a small bound on the amount of source inspected.
  const selectors =
    /\bfun\s+(\w+)\s*\(\s*\)\s*(?::\s*String\s*)?=\s*when\s*\(\w+\)\s*\{([^{}]{1,512})\}/g;
  for (const m of content.matchAll(selectors)) {
    if (!isCode(m.index)) continue;
    const arms = m[2]
      .trim()
      .split(/[\r\n;]+/)
      .map((line) => /^\s*(?:\w+|"[\w.-]+")\s*->\s*("[\w./-]+")\s*$/.exec(line));
    if (!arms.every(Boolean) || !/\belse\s*->/.test(m[2])) continue;
    bind(
      m[1] + "()",
      arms.map((arm) => arm![1]),
    );
  }
  return bindings;
}

// BouncyCastle lightweight-API class instantiations.
const RE_JAVA_BC =
  /\bnew\s+(RSAKeyPairGenerator|DSAKeyPairGenerator|ECKeyPairGenerator|ECDSASigner|Ed25519Signer|Ed448Signer|X25519Agreement|X448Agreement|ECDHBasicAgreement|DHBasicAgreement|X25519KeyPairGenerator|X448KeyPairGenerator|Ed25519KeyPairGenerator|Ed448KeyPairGenerator|X448PrivateKeyParameters|RSAEngine|OAEPEncoding)\s*\(/g;

// BouncyCastle lightweight-API curve/EdDSA classes as a BARE constructor call —
// the Kotlin form (`X448KeyPairGenerator()`, no `new` keyword). RE_JAVA_BC above
// only matches the Java `new <Class>(` form, so Kotlin sources that drive the
// lightweight API directly are missed. The negative lookbehind `(?<!\bnew\s+)`
// keeps this additive: `new X448Agreement(` stays with RE_JAVA_BC (java-xdh),
// while bare `X448Agreement(` routes to the family-specific rules below. Scoped
// to the exact X448/X25519/Ed448/Ed25519 class names to stay precise.
const RE_JAVA_BC_CURVE =
  /(?<!\bnew\s+)\b(X448KeyPairGenerator|X448Agreement|X448PrivateKeyParameters|X25519KeyPairGenerator|X25519Agreement|Ed448KeyPairGenerator|Ed448Signer|Ed25519KeyPairGenerator|Ed25519Signer)\s*\(/g;

// The non-curve BouncyCastle classes (RSA/EC/DSA/DH keygen, signers, engines) as a
// BARE constructor call — the Kotlin form, `ECKeyPairGenerator()` with no `new`. Java
// and Scala instantiate Java classes with `new` (caught by RE_JAVA_BC), so bare calls
// to these distinctive class names are Kotlin. The `(?<!\bnew\s+)` avoids double-
// counting the `new` form; routed through the same BC_CLASS_RULES map.
const RE_JAVA_BC_BARE =
  /(?<!\bnew\s+)\b(RSAKeyPairGenerator|DSAKeyPairGenerator|ECKeyPairGenerator|ECDSASigner|ECDHBasicAgreement|DHBasicAgreement|RSAEngine|OAEPEncoding)\s*\(/g;

// Insecure JSSE / TLS configuration expressed in Java source. Mirrors the JS
// tlsDetector in source.ts (category "tls"): a legacy SSL/TLS protocol version
// requested from SSLContext, and TLS hostname verification neutered via an
// all-trusting verifier (Apache HttpClient's NoopHostnameVerifier /
// ALLOW_ALL_HOSTNAME_VERIFIER).
// `TLSv1(?:\.1)?` catches both TLS 1.0 and the equally-deprecated TLS 1.1 (RFC 8996),
// mirroring the JS tlsDetector; the closing `"` keeps `"TLSv1.2"`/`"TLSv1.3"`/`"TLS"`
// from matching. `SSLv2` is included alongside `SSLv3`.
const RE_JAVA_TLS_LEGACY =
  /\bSSLContext\s*\.\s*getInstance\s*\(\s*"(SSL|SSLv2|SSLv3|TLSv1(?:\.1)?)"/g;
// Require a USAGE position, not a bare identifier: `NoopHostnameVerifier` followed by
// `(` (construction) or `.` (`.INSTANCE`), and `ALLOW_ALL_HOSTNAME_VERIFIER` preceded
// by `.` (member access). This keeps `new NoopHostnameVerifier()` and
// `SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER` while dropping the common
// false positive of a plain `import …NoopHostnameVerifier;` line.
const RE_JAVA_TLS_NOVERIFY = /\bNoopHostnameVerifier\s*[.(]|\.\s*ALLOW_ALL_HOSTNAME_VERIFIER\b/g;

// Identifier-form JWT/JOSE signature algorithms (audit F7). The quoted-string
// alg token ("RS256") is caught by the language-agnostic jwt-jose detector, but
// the Java JWT libraries pass the alg as an IDENTIFIER, not a string literal:
// jjwt's `SignatureAlgorithm.RS256` and auth0 java-jwt's `Algorithm.RSA256` /
// `Algorithm.ECDSA256`. ("SignatureAlgorithm" has no word boundary before its
// "Algorithm", so the auth0 branch cannot re-match the jjwt form.)
const RE_JAVA_JWT_ALG =
  /\bSignatureAlgorithm\.(?:RS|PS|ES)(?:256|384|512)\b|\bAlgorithm\.(?:RSA|ECDSA)(?:256|384|512)\b/g;

/* -------------------------------------------------------------------------- */
/* Rule catalog                                                               */
/* -------------------------------------------------------------------------- */

const RULE_JAVA_RSA: RuleMeta = {
  id: "java-rsa",
  title: "Java RSA key/encryption",
  description: "JCA RSA KeyPairGenerator / Cipher / KeyFactory",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical RSA (Java/JCA) is not quantum-safe and RSA encryption is HNDL-exposed.",
};
const RULE_JAVA_RSA_SIGN: RuleMeta = {
  id: "java-rsa-sign",
  title: "Java RSA signature",
  description: 'JCA Signature.getInstance("…withRSA")',
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical RSA signing (Java/JCA) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_JAVA_EC_KEYGEN: RuleMeta = {
  id: "java-ec-keygen",
  title: "Java EC key generation",
  description: 'JCA KeyPairGenerator.getInstance("EC")',
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Generates a classical EC key pair (Java/JCA). EC keys feed BOTH ECDSA signatures and ECDH key agreement; the ECDH path is harvest-now-decrypt-later exposed.",
  remediation:
    "For key agreement: hybrid X25519MLKEM768 (ML-KEM-768). For signatures: ML-DSA-65 (FIPS 204).",
};
const RULE_JAVA_EC_PARAMETERS: RuleMeta = {
  ...RULE_JAVA_EC_KEYGEN,
  id: "java-ec-parameters",
  title: "Java named elliptic curve selection",
  description: "BouncyCastle ECNamedCurveTable parameter lookup",
  confidence: "medium",
  message: "Selects classical EC parameters usable for ECDH or ECDSA.",
};
const RULE_JAVA_ECDSA_SIGN: RuleMeta = {
  id: "java-ecdsa-sign",
  title: "Java ECDSA signature",
  description: 'JCA Signature.getInstance("…withECDSA")',
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "ECDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical ECDSA signing (Java/JCA) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_JAVA_ECDH: RuleMeta = {
  id: "java-ecdh",
  title: "Java ECDH key agreement",
  description: 'JCA KeyAgreement.getInstance("ECDH")',
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Elliptic-curve Diffie-Hellman (Java/JCA) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_JAVA_DSA: RuleMeta = {
  id: "java-dsa",
  title: "Java DSA key/signature",
  description: "JCA DSA KeyPairGenerator / Signature",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "DSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical DSA (Java/JCA) is deprecated and forgeable by a quantum attacker.",
  remediation: "Rotate off DSA and migrate to ML-DSA-65 (FIPS 204).",
};
const RULE_JAVA_DH: RuleMeta = {
  id: "java-dh",
  title: "Java Diffie-Hellman key exchange",
  description: "JCA DiffieHellman KeyPairGenerator / KeyAgreement",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "DH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Finite-field Diffie-Hellman (Java/JCA) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_JAVA_XDH: RuleMeta = {
  id: "java-xdh",
  title: "Java X25519/X448 key agreement",
  description: "JCA XDH / X25519 / X448 (KeyPairGenerator / KeyAgreement)",
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X25519/X448 (Java/JCA) is modern but still classical key agreement — harvest-now-decrypt-later.",
};
// Keep the existing java-xdh rule ID (and its suppressions) for Java
// constructors and factories, but report the explicitly named curve.
const JAVA_X448: RuleMeta = { ...RULE_JAVA_XDH, algorithm: "X448" };
const RULE_JAVA_EDDSA: RuleMeta = {
  id: "java-eddsa",
  title: "Java Ed25519/Ed448 signature",
  description: "JCA EdDSA / Ed25519 / Ed448",
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Ed25519/Ed448 (Java/JCA) is a modern but still classical signature scheme.",
};
// BouncyCastle lightweight-API rules for bare (Kotlin-form) constructor calls.
// Split by family so X448 and X25519 report their own algorithm string (java-xdh
// lumps both under "X25519"). Severity/CWE copied from the JCA siblings above.
const RULE_JAVA_BC_X448: RuleMeta = {
  id: "java-bc-x448",
  title: "Java/Kotlin X448 key agreement (BouncyCastle lightweight API)",
  description: "BouncyCastle X448KeyPairGenerator / X448Agreement / X448PrivateKeyParameters",
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X448",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X448 (Java/Kotlin, BouncyCastle lightweight API) is modern but still classical key agreement — harvest-now-decrypt-later.",
};
const RULE_JAVA_BC_X25519: RuleMeta = {
  id: "java-bc-x25519",
  title: "Java/Kotlin X25519 key agreement (BouncyCastle lightweight API)",
  description: "BouncyCastle X25519KeyPairGenerator / X25519Agreement",
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X25519 (Java/Kotlin, BouncyCastle lightweight API) is modern but still classical key agreement — harvest-now-decrypt-later.",
};
const RULE_JAVA_BC_EDDSA: RuleMeta = {
  id: "java-bc-eddsa",
  title: "Java/Kotlin Ed25519/Ed448 signature (BouncyCastle lightweight API)",
  description:
    "BouncyCastle Ed448KeyPairGenerator / Ed448Signer / Ed25519KeyPairGenerator / Ed25519Signer",
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Ed25519/Ed448 (Java/Kotlin, BouncyCastle lightweight API) is a modern but still classical signature scheme.",
};
const RULE_JAVA_TLS_LEGACY: RuleMeta = {
  id: "java-tls-legacy-version",
  title: "Legacy SSL/TLS version requested",
  description: 'SSLContext.getInstance("SSL" | "SSLv3" | "TLSv1")',
  category: "tls",
  severity: "medium",
  confidence: "high",
  hndl: false,
  cwe: CWE_WEAK_STRENGTH,
  message: "SSL/SSLv3/TLS 1.0 are deprecated and insecure (Java/JSSE); require TLS 1.3.",
  remediation: 'Use SSLContext.getInstance("TLSv1.3") and prefer PQC-hybrid key exchange.',
};
const RULE_JAVA_TLS_NOVERIFY: RuleMeta = {
  id: "java-tls-hostname-verification-disabled",
  title: "TLS hostname verification disabled",
  description: "NoopHostnameVerifier / ALLOW_ALL_HOSTNAME_VERIFIER",
  category: "tls",
  severity: "high",
  confidence: "high",
  hndl: false,
  cwe: CWE_CERT_VALIDATION,
  message: "An all-trusting hostname verifier (Java) disables TLS hostname checking (MITM risk).",
  remediation: "Remove the all-trusting verifier; rely on the default hostname verifier.",
};
const RULE_JAVA_JWT_ALG: RuleMeta = {
  id: "java-jwt-alg",
  title: "Java identifier-form JWT/JOSE algorithm",
  description: "jjwt SignatureAlgorithm.RS/PS/ES* / auth0 Algorithm.RSA*/ECDSA*",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "unknown",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "A classical JWT/JOSE signature algorithm (Java, identifier form) is used, forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204); track IETF PQC JOSE/COSE algorithms",
};

/**
 * Classify a `<factory>.getInstance("<alg>")` pair into a rule, or null when the
 * algorithm is not classical asymmetric crypto (AES, HMAC, PBKDF2, hashes, …).
 * `alg` is normalised to upper-case with any Cipher transformation suffix
 * (`RSA/ECB/OAEPPadding` → `RSA`) stripped.
 */
function classifyGetInstance(factory: string, rawAlg: string): RuleMeta | null {
  const alg = rawAlg.split("/")[0].trim().toUpperCase();
  const isSignature = factory === "Signature";

  if (alg.includes("ECDSA")) return RULE_JAVA_ECDSA_SIGN;
  // ECIES (EC Integrated Encryption Scheme, incl. `ECIESwithAES-CBC`) is classical EC
  // public-key ENCRYPTION — harvest-now-decrypt-later exposed. Checked before the EC
  // branches below (which would otherwise miss it) and the RSA/DSA checks.
  if (alg.includes("ECIES")) return RULE_JAVA_ECDH;
  if (alg.includes("ECDH")) return RULE_JAVA_ECDH;
  if (alg === "EC") return isSignature ? RULE_JAVA_ECDSA_SIGN : RULE_JAVA_EC_KEYGEN;
  if (alg.includes("ED25519") || alg.includes("ED448") || alg.includes("EDDSA"))
    return RULE_JAVA_EDDSA;
  if (alg === "X448") return JAVA_X448;
  if (alg === "X25519" || alg === "XDH") return RULE_JAVA_XDH;
  // RSASSA-PSS is an RSA *signature* scheme, not encryption/KEM. The string
  // contains "RSA", so it must be caught here — BEFORE the generic RSA branch
  // below, which would otherwise (mis)classify it as HNDL-exposed RSA
  // encryption (java-rsa / hndl:true). Signatures are hndl:false. (Fixes F8.)
  if (alg.includes("PSS")) return RULE_JAVA_RSA_SIGN;
  if (alg.includes("RSA")) return isSignature ? RULE_JAVA_RSA_SIGN : RULE_JAVA_RSA;
  // Do not classify ML-DSA, SLH-DSA or another provider's DSA-suffixed name as DSA.
  if (/^(?:[\w-]+WITH)?DSA(?:INP1363FORMAT)?$/.test(alg)) return RULE_JAVA_DSA;
  if (alg.includes("DH") || alg.includes("DIFFIEHELLMAN")) return RULE_JAVA_DH;
  return null;
}

/** BouncyCastle lightweight-API class name → rule. */
const BC_CLASS_RULES: Record<string, RuleMeta> = {
  RSAKeyPairGenerator: RULE_JAVA_RSA,
  DSAKeyPairGenerator: RULE_JAVA_DSA,
  ECKeyPairGenerator: RULE_JAVA_EC_KEYGEN,
  ECDSASigner: RULE_JAVA_ECDSA_SIGN,
  Ed25519Signer: RULE_JAVA_EDDSA,
  Ed448Signer: RULE_JAVA_EDDSA,
  X25519Agreement: RULE_JAVA_XDH,
  X448Agreement: JAVA_X448,
  ECDHBasicAgreement: RULE_JAVA_ECDH,
  DHBasicAgreement: RULE_JAVA_DH,
  X25519KeyPairGenerator: RULE_JAVA_XDH,
  X448KeyPairGenerator: JAVA_X448,
  X448PrivateKeyParameters: JAVA_X448,
  Ed25519KeyPairGenerator: RULE_JAVA_EDDSA,
  Ed448KeyPairGenerator: RULE_JAVA_EDDSA,
  RSAEngine: RULE_JAVA_RSA,
  OAEPEncoding: RULE_JAVA_RSA,
};

/** BouncyCastle lightweight-API bare-constructor class name → family rule. */
const BC_CURVE_CLASS_RULES: Record<string, RuleMeta> = {
  X448KeyPairGenerator: RULE_JAVA_BC_X448,
  X448Agreement: RULE_JAVA_BC_X448,
  X448PrivateKeyParameters: RULE_JAVA_BC_X448,
  X25519KeyPairGenerator: RULE_JAVA_BC_X25519,
  X25519Agreement: RULE_JAVA_BC_X25519,
  Ed448KeyPairGenerator: RULE_JAVA_BC_EDDSA,
  Ed448Signer: RULE_JAVA_BC_EDDSA,
  Ed25519KeyPairGenerator: RULE_JAVA_BC_EDDSA,
  Ed25519Signer: RULE_JAVA_BC_EDDSA,
};

/** Detects classical asymmetric crypto in Java / Kotlin (JCA + BouncyCastle). */
export const javaDetector: Detector = {
  id: "java-crypto",
  description:
    "Classical asymmetric crypto on the JVM — Java/Kotlin/Scala (JCA getInstance + BouncyCastle)",
  scope: "source",
  language: "java",
  rules: [
    RULE_JAVA_RSA,
    RULE_JAVA_RSA_SIGN,
    RULE_JAVA_EC_KEYGEN,
    RULE_JAVA_EC_PARAMETERS,
    RULE_JAVA_ECDSA_SIGN,
    RULE_JAVA_ECDH,
    RULE_JAVA_DSA,
    RULE_JAVA_DH,
    RULE_JAVA_XDH,
    RULE_JAVA_EDDSA,
    RULE_JAVA_BC_X448,
    RULE_JAVA_BC_X25519,
    RULE_JAVA_BC_EDDSA,
    RULE_JAVA_TLS_LEGACY,
    RULE_JAVA_TLS_NOVERIFY,
    RULE_JAVA_JWT_ALG,
  ],
  appliesTo: (f) => hasExtension(f, JAVA_EXTENSIONS),
  detect({ file, content }): Finding[] {
    const findings: Finding[] = [];

    const isCode = codePosition(file, content);
    let bindings: Map<string, string[]> | undefined;
    const signingSite = file.toLowerCase().endsWith(".java")
      ? signingGenerator(content, isCode)
      : undefined;
    eachMatch(RE_JAVA_GETINSTANCE, content, (m) => {
      if (!isCode(m.index)) return;
      if (m[3]) bindings ??= jcaBindings(content, isCode);
      const built = m[3] && !m[4] ? precedingBuilder(content, m.index, m[3], isCode) : undefined;
      const algorithms = m[2]
        ? [m[2]]
        : built
          ? [built]
          : (bindings?.get(m[3] + (m[4] ? "()" : "")) ?? []);
      const seen = new Set<string>();
      for (const alg of algorithms) {
        const rule = classifyGetInstance(m[1], alg);
        if (!rule || seen.has(rule.id + rule.algorithm)) continue;
        seen.add(rule.id + rule.algorithm);
        findings.push(
          findingFromRule(
            rule,
            { file, content, index: m.index, matchLength: m[0].length },
            m.index === signingSite
              ? {
                  algorithm: "ECDSA",
                  category: "signature",
                  confidence: "medium",
                  hndl: false,
                  title: "Java EC key generation for inferred ECDSA use",
                  message:
                    "ECDSA use is inferred from this class's signature initialization. Confirm whether the generated keys also serve key agreement.",
                }
              : algorithms.length > 1 || built
                ? { confidence: "medium" }
                : {},
          ),
        );
      }
    });

    eachMatch(
      /\bECNamedCurveTable\s*\.\s*getParameterSpec\s*\(\s*"(?:secp(?:(?:192|224|256)[kr]|(?:384|521)r)1|prime256v1)"\s*\)/g,
      content,
      (m) => {
        if (isCode(m.index))
          findings.push(
            findingFromRule(RULE_JAVA_EC_PARAMETERS, {
              file,
              content,
              index: m.index,
              matchLength: m[0].length,
            }),
          );
      },
    );

    eachMatch(RE_JAVA_BC, content, (m) => {
      if (!isCode(m.index)) return;
      const rule = BC_CLASS_RULES[m[1]];
      if (!rule) return;
      findings.push(
        findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
      );
    });

    // BouncyCastle lightweight-API classes as a bare constructor call (Kotlin
    // form, no `new`). RE_JAVA_BC_CURVE's negative lookbehind excludes the
    // `new <Class>(` form already handled above, so this only adds the missed
    // 448/25519 Kotlin-style matches — no double-counting.
    eachMatch(RE_JAVA_BC_CURVE, content, (m) => {
      if (!isCode(m.index)) return;
      const rule = BC_CURVE_CLASS_RULES[m[1]];
      if (!rule) return;
      findings.push(
        findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
      );
    });

    // Bare (Kotlin-form) constructor calls to the non-curve BC classes — same rules
    // as the `new` form, routed via BC_CLASS_RULES.
    eachMatch(RE_JAVA_BC_BARE, content, (m) => {
      if (!isCode(m.index)) return;
      const rule = BC_CLASS_RULES[m[1]];
      if (!rule) return;
      findings.push(
        findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
      );
    });

    // Legacy SSL/TLS protocol version requested from SSLContext.
    eachMatch(RE_JAVA_TLS_LEGACY, content, (m) => {
      findings.push(
        findingFromRule(RULE_JAVA_TLS_LEGACY, {
          file,
          content,
          index: m.index,
          matchLength: m[0].length,
        }),
      );
    });

    // All-trusting hostname verifier — disables TLS hostname verification.
    eachMatch(RE_JAVA_TLS_NOVERIFY, content, (m) => {
      findings.push(
        findingFromRule(RULE_JAVA_TLS_NOVERIFY, {
          file,
          content,
          index: m.index,
          matchLength: m[0].length,
        }),
      );
    });

    // Identifier-form JWT/JOSE signature algorithms (jjwt / auth0).
    eachMatch(RE_JAVA_JWT_ALG, content, (m) => {
      findings.push(
        findingFromRule(RULE_JAVA_JWT_ALG, {
          file,
          content,
          index: m.index,
          matchLength: m[0].length,
        }),
      );
    });

    return findings;
  },
};
