/**
 * Source-code detector for classical, non-quantum-safe asymmetric cryptography
 * in Go. Same lexical (regex-over-source) strategy as the JS/TS and Python
 * detectors. Go's crypto lives almost entirely in the highly-standardized
 * `crypto/*` standard library, so package-qualified calls (`rsa.GenerateKey`,
 * `ecdsa.SignASN1`, `ecdh.X25519`, …) are precise, low-false-positive signals.
 *
 * Covered:
 *   - crypto/rsa   — GenerateKey, EncryptOAEP/PKCS1v15, SignPKCS1v15/PSS, DecryptOAEP, VerifyPKCS1v15/PSS
 *   - crypto/ecdsa — GenerateKey, Sign/SignASN1, Verify/VerifyASN1
 *   - crypto/ecdh  — P256/P384/P521/X25519 curve construction (key agreement)
 *   - crypto/elliptic — GenerateKey / ScalarMult (classic pre-1.20 ECDH)
 *   - crypto/ed25519 — GenerateKey, Sign, Verify
 *   - crypto/dsa   — GenerateKey, GenerateParameters (deprecated)
 *   - crypto/x509  — RSA and ECDSA key handlers, generic key and certificate APIs
 *   - crypto/tls   — InsecureSkipVerify, legacy MinVersion (transport config hygiene)
 *
 * HNDL policy mirrors the other detectors: KEM / key agreement (RSA encryption,
 * ECDH) is harvest-now-decrypt-later exposed (hndl:true); signatures (RSA-sign,
 * ECDSA, Ed25519, DSA) are hndl:false but still forgeable by a quantum attacker.
 * Unlike Node's ambiguous `'ec'` keygen, Go's `ecdsa.GenerateKey` is
 * signature-specific and Go's key agreement lives in the separate `crypto/ecdh`
 * package, so the two are classified precisely rather than conservatively merged.
 */
import type { Detector, Finding, RuleMeta } from "../types.js";
import { codePosition } from "../comments.js";
import { sourceBindings } from "./source-bindings.js";
import { GO_EXTENSIONS, eachMatch, findingFromRule, hasExtension } from "../detect-utils.js";
import { CWE_BROKEN_CRYPTO, CWE_CERT_VALIDATION, CWE_WEAK_STRENGTH } from "../cwe.js";

/* -------------------------------------------------------------------------- */
/* Precompiled regexes (module scope)                                         */
/* -------------------------------------------------------------------------- */

// Classic pre-1.20 elliptic-curve key agreement also appears as a method call.
const RE_GO_SCALAR = /\.ScalarMult\s*\(/g;
// Go TLS misconfiguration (crypto/tls). Mirrors the JS tlsDetector: disabled
// certificate verification and a legacy TLS/SSL version floor.
const RE_GO_TLS_SKIP_VERIFY = /InsecureSkipVerify:\s*true/g;
const RE_GO_TLS_LEGACY_VERSION = /MinVersion:\s*tls\.Version(?:TLS1[01]|SSL30)/g;
// Identifier-form golang-jwt signing methods (audit gap: the quoted "RS256" alg
// token is caught by the language-agnostic jwt-jose detector, but golang-jwt
// passes the alg as an EXPORTED IDENTIFIER — `jwt.SigningMethodRS256`,
// `jwt.SigningMethodES256`, `jwt.SigningMethodEdDSA` — which the string rule
// misses. RS*/PS* → RSA, ES* → ECDSA, EdDSA → EdDSA. The `\b`s keep it precise:
// HS* HMAC methods and longer look-alikes (`SigningMethodRS2560`) do not match.
const RE_GO_JWT_SIGNINGMETHOD =
  /\bSigningMethod(RS|PS|ES)(?:256|384|512)\b|\bSigningMethodEdDSA\b/g;

/* -------------------------------------------------------------------------- */
/* Rule catalog                                                               */
/* -------------------------------------------------------------------------- */

const RULE_GO_RSA_KEYGEN: RuleMeta = {
  id: "go-rsa-keygen",
  title: "Go RSA key generation",
  description: "crypto/rsa GenerateKey / GenerateMultiPrimeKey",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Generates a classical RSA key pair (Go), which is not quantum-safe.",
};
const RULE_GO_RSA_ENCRYPT: RuleMeta = {
  id: "go-rsa-encrypt",
  title: "Go RSA public-key encryption",
  description: "crypto/rsa EncryptOAEP / EncryptPKCS1v15",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "RSA public-key encryption (Go) is broken by Shor's algorithm and exposed to harvest-now-decrypt-later.",
};
const RULE_GO_RSA_SIGN: RuleMeta = {
  id: "go-rsa-sign",
  title: "Go RSA signature",
  description: "crypto/rsa SignPKCS1v15 / SignPSS",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical RSA signing (Go) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_GO_ECDSA: RuleMeta = {
  id: "go-ecdsa",
  title: "Go ECDSA key/signature",
  description: "crypto/ecdsa GenerateKey / Sign / SignASN1",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "ECDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical ECDSA (Go) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_GO_ECDH: RuleMeta = {
  id: "go-ecdh",
  title: "Go ECDH key exchange",
  description: "crypto/ecdh P256/P384/P521 key agreement",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Elliptic-curve Diffie-Hellman (Go crypto/ecdh) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_GO_X25519: RuleMeta = {
  id: "go-x25519",
  title: "Go X25519 key exchange",
  description: "crypto/ecdh X25519 key agreement",
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X25519 (Go crypto/ecdh) is modern but still classical key agreement — harvest-now-decrypt-later.",
};
const RULE_GO_ED25519: RuleMeta = {
  id: "go-ed25519",
  title: "Go Ed25519 signature",
  description: "crypto/ed25519 GenerateKey / Sign",
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Ed25519 (Go) is a modern but still classical signature scheme.",
};
const RULE_GO_DSA: RuleMeta = {
  id: "go-dsa",
  title: "Go DSA key/usage",
  description: "crypto/dsa GenerateKey / GenerateParameters",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "DSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical DSA (Go) is deprecated and forgeable by a quantum attacker.",
  remediation: "Rotate off DSA and migrate to ML-DSA-65 (FIPS 204).",
};
const RULE_GO_RSA_DECRYPT: RuleMeta = {
  id: "go-rsa-decrypt",
  title: "Go RSA public-key decryption",
  description: "crypto/rsa DecryptOAEP / DecryptPKCS1v15",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "RSA public-key decryption (Go) recovers data protected by a classical KEM — harvest-now-decrypt-later exposed.",
};
const RULE_GO_RSA_VERIFY: RuleMeta = {
  id: "go-rsa-verify",
  title: "Go RSA signature verification",
  description: "crypto/rsa VerifyPKCS1v15 / VerifyPSS",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Verifies classical RSA signatures (Go), which are forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_GO_ECDSA_VERIFY: RuleMeta = {
  id: "go-ecdsa-verify",
  title: "Go ECDSA signature verification",
  description: "crypto/ecdsa Verify / VerifyASN1",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "ECDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Verifies classical ECDSA signatures (Go), which are forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_GO_ED25519_VERIFY: RuleMeta = {
  id: "go-ed25519-verify",
  title: "Go Ed25519 signature verification",
  description: "crypto/ed25519 Verify",
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Verifies Ed25519 signatures (Go) — modern but still classical and quantum-forgeable.",
};
const RULE_GO_ECDH_CLASSIC: RuleMeta = {
  id: "go-ecdh-classic",
  title: "Go classic EC key agreement (crypto/elliptic)",
  description: "crypto/elliptic GenerateKey / ScalarMult (pre-1.20 ECDH)",
  category: "key-exchange",
  severity: "high",
  confidence: "medium",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Low-level elliptic-curve key agreement (Go crypto/elliptic) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_GO_TLS_SKIP_VERIFY: RuleMeta = {
  id: "go-tls-insecure-skip-verify",
  title: "Go TLS certificate verification disabled",
  description: "crypto/tls Config InsecureSkipVerify: true",
  category: "tls",
  severity: "high",
  confidence: "high",
  hndl: false,
  cwe: CWE_CERT_VALIDATION,
  message: "InsecureSkipVerify:true disables TLS certificate verification (Go) — MITM risk.",
  remediation: "Remove InsecureSkipVerify:true; verify certificates properly.",
};
const RULE_GO_TLS_LEGACY_VERSION: RuleMeta = {
  id: "go-tls-legacy-version",
  title: "Go legacy TLS version pinned",
  description: "crypto/tls MinVersion pinned to TLS 1.0/1.1 or SSL 3.0",
  category: "tls",
  severity: "medium",
  confidence: "high",
  hndl: false,
  cwe: CWE_WEAK_STRENGTH,
  message:
    "MinVersion pins a deprecated TLS/SSL floor (TLS 1.0/1.1 or SSL 3.0) in Go; require TLS 1.3.",
  remediation: "Set MinVersion: tls.VersionTLS13 and prefer PQC-hybrid key exchange.",
};
const RULE_GO_JWT_SIGNINGMETHOD: RuleMeta = {
  id: "go-jwt-signingmethod",
  title: "Go identifier-form JWT signing method",
  description: "golang-jwt SigningMethodRS/PS/ES* / SigningMethodEdDSA identifier",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "unknown", // representative umbrella; refined per-match (RSA/ECDSA/EdDSA)
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "A classical JWT signature algorithm (Go golang-jwt, identifier form) is used, forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204); track IETF PQC JOSE/COSE algorithms",
};

// Include function references as well as calls. Only PKCS#1 and EC handlers
// specify a key type. PKCS#8, PKIX and certificates need the actual input.
const RE_GO_X509_PARSE =
  /(?=[a-zA-Z_])(?<![\w.])(?<!\.\s+)(?:([a-zA-Z_]\w*)\s*\.\s*)?((?:Parse|Marshal)(?:PKCS1(?:Private|Public)Key|ECPrivateKey|PKCS8PrivateKey|PKIXPublicKey)|ParseCertificates|(?:Parse|Create)Certificate(?:Request)?)\b/g;
const RULE_GO_X509_PARSE: RuleMeta = {
  id: "go-x509-parse",
  title: "Go x509 classical key/certificate handling",
  description: "x509.Parse*/Marshal*/Create* for RSA/EC/PKIX keys and X.509 certificates",
  category: "certificate",
  severity: "medium",
  confidence: "medium",
  algorithm: "unknown",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "This code parses/marshals classical asymmetric key or X.509 certificate material (x509.*), a quantum forgery/harvest surface.",
  remediation:
    "Inventory the key/cert types handled here; plan PQC (ML-DSA) certificate + key migration.",
};

const RULE_GO_X448: RuleMeta = {
  ...RULE_GO_X25519,
  id: "go-x448",
  title: "Go X448 key agreement",
  description: "CIRCL dh/x448 key generation or agreement",
  algorithm: "X448",
  message: "CIRCL X448 key agreement is exposed to harvest-now-decrypt-later.",
};
const RULE_GO_SECP: RuleMeta = {
  ...RULE_GO_ECDH_CLASSIC,
  id: "go-secp256k1",
  title: "Go secp256k1 key generation",
  description: "Decred secp256k1 private key generation",
  message: "A secp256k1 private key can be used for ECDSA signatures or ECDH key agreement.",
};

// Resolve qualified and dot-imported calls through the same allowlist. Retain
// the conventional standard library names in incomplete snippets, but let an
// explicit import (even an unrelated one) take precedence.
const GO_CALLS = new Map<string, Record<string, RuleMeta>>([
  [
    "crypto/rsa",
    {
      GenerateKey: RULE_GO_RSA_KEYGEN,
      GenerateMultiPrimeKey: RULE_GO_RSA_KEYGEN,
      EncryptOAEP: RULE_GO_RSA_ENCRYPT,
      EncryptPKCS1v15: RULE_GO_RSA_ENCRYPT,
      SignPKCS1v15: RULE_GO_RSA_SIGN,
      SignPSS: RULE_GO_RSA_SIGN,
      DecryptOAEP: RULE_GO_RSA_DECRYPT,
      DecryptPKCS1v15: RULE_GO_RSA_DECRYPT,
      VerifyPKCS1v15: RULE_GO_RSA_VERIFY,
      VerifyPSS: RULE_GO_RSA_VERIFY,
    },
  ],
  [
    "crypto/ecdsa",
    {
      GenerateKey: RULE_GO_ECDSA,
      Sign: RULE_GO_ECDSA,
      SignASN1: RULE_GO_ECDSA,
      Verify: RULE_GO_ECDSA_VERIFY,
      VerifyASN1: RULE_GO_ECDSA_VERIFY,
    },
  ],
  [
    "crypto/ed25519",
    { GenerateKey: RULE_GO_ED25519, Sign: RULE_GO_ED25519, Verify: RULE_GO_ED25519_VERIFY },
  ],
  ["crypto/dsa", { GenerateKey: RULE_GO_DSA, GenerateParameters: RULE_GO_DSA }],
  [
    "crypto/ecdh",
    { P256: RULE_GO_ECDH, P384: RULE_GO_ECDH, P521: RULE_GO_ECDH, X25519: RULE_GO_X25519 },
  ],
  ["crypto/elliptic", { GenerateKey: RULE_GO_ECDH_CLASSIC }],
  ["github.com/cloudflare/circl/dh/x448", { KeyGen: RULE_GO_X448, Shared: RULE_GO_X448 }],
  [
    "github.com/decred/dcrd/dcrec/secp256k1/v4",
    { GeneratePrivateKey: RULE_GO_SECP, GeneratePrivateKeyFromRand: RULE_GO_SECP },
  ],
]);
const GO_SSH = "golang.org/x/crypto/ssh";
function goBindings(content: string, isCode: (index: number) => boolean) {
  const imports = new Map<string, string>();
  let sshDot = false;
  let x509Dot = false;
  let dots = 0;
  const bare = new Map<string, RuleMeta | undefined>();
  for (const block of content.matchAll(/\bimport\b\s*(?:\(([^)]{0,16384})\)|([^\r\n]+))/g)) {
    if (!isCode(block.index)) continue;
    const specs = block[1] ?? block[2];
    const base = block.index + block[0].length - specs.length - (block[1] !== undefined ? 1 : 0);
    for (const spec of specs.matchAll(
      /(?:^|[;\n])[ \t]*((?:\.|[a-zA-Z_]\w*)?[ \t]*"([^"\r\n]+)")/g,
    )) {
      const path = spec[2];
      const alias = spec[1].slice(0, spec[1].indexOf('"')).trim();
      const start = base + spec.index + spec[0].length - spec[1].length;
      // For default imports the quoted path itself is a string. Check the
      // preceding separator so a path inside a block comment stays inactive.
      if (!isCode(alias ? start : start - 1)) continue;
      const name = path
        .replace(/\/v\d+$/, "")
        .split("/")
        .pop()!;
      if (alias && path === "crypto/" + name && !imports.has(name)) imports.set(name, "");
      if (alias === "_") continue;
      if (alias === ".") {
        dots++;
        if (path === GO_SSH) sshDot = true;
        if (path === "crypto/x509") x509Dot = true;
        for (const [method, rule] of Object.entries(GO_CALLS.get(path) ?? {})) {
          bare.set(method, bare.has(method) ? undefined : rule);
        }
      } else {
        imports.set(alias || name, path);
      }
    }
  }
  return { imports, bare, sshDot: sshDot && dots === 1, x509Dot: x509Dot && dots === 1 };
}

function dropShadowedAliases(aliases: Set<string>, source: ReturnType<typeof sourceBindings>) {
  if (!source) return;
  const { tokens, word } = source;
  // A local binding can shadow the imported package. Prefer an unresolved
  // file to assigning its calls to the wrong provider.
  for (let i = 0; i < tokens.length; i++) {
    if (!aliases.has(word(i))) continue;
    if (
      word(i + 1) === ":=" ||
      word(i - 1) === "var" ||
      ((word(i - 1) === "(" || word(i - 1) === ",") && /^[a-zA-Z_*]/.test(word(i + 1)))
    )
      aliases.delete(word(i));
  }
}

/** Detects classical asymmetric crypto in Go source (crypto/* standard library). */
export const goDetector: Detector = {
  id: "go-crypto",
  description: "Classical asymmetric crypto in Go (crypto/rsa, ecdsa, ecdh, ed25519, dsa)",
  scope: "source",
  language: "go",
  rules: [
    RULE_GO_RSA_KEYGEN,
    RULE_GO_RSA_ENCRYPT,
    RULE_GO_RSA_SIGN,
    RULE_GO_ECDSA,
    RULE_GO_ECDH,
    RULE_GO_X25519,
    RULE_GO_X448,
    RULE_GO_SECP,
    RULE_GO_ED25519,
    RULE_GO_DSA,
    RULE_GO_RSA_DECRYPT,
    RULE_GO_RSA_VERIFY,
    RULE_GO_ECDSA_VERIFY,
    RULE_GO_ED25519_VERIFY,
    RULE_GO_ECDH_CLASSIC,
    RULE_GO_TLS_SKIP_VERIFY,
    RULE_GO_TLS_LEGACY_VERSION,
    RULE_GO_JWT_SIGNINGMETHOD,
    RULE_GO_X509_PARSE,
  ],
  appliesTo: (f) => hasExtension(f, GO_EXTENSIONS),
  detect({ file, content }): Finding[] {
    const findings: Finding[] = [];
    const isCode = codePosition(file, content);
    const add = (re: RegExp, rule: RuleMeta) =>
      eachMatch(
        re,
        content,
        (m) =>
          isCode(m.index) &&
          findings.push(
            findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
          ),
      );

    const { imports, bare, x509Dot } = goBindings(content, isCode);
    eachMatch(
      /(?=[a-zA-Z_])(?<![\w.])(?<!\.\s+)(?:([a-zA-Z_]\w*)\s*\.\s*)?([A-Z]\w*)\s*\(/g,
      content,
      (m) => {
        const [, name, method] = m;
        const rule = name
          ? GO_CALLS.get(imports.get(name) ?? "crypto/" + name)?.[method]
          : bare.get(method);
        if (!rule || !isCode(m.index)) return;
        findings.push(
          findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
        );
      },
    );
    add(RE_GO_SCALAR, RULE_GO_ECDH_CLASSIC);
    add(RE_GO_TLS_SKIP_VERIFY, RULE_GO_TLS_SKIP_VERIFY);
    add(RE_GO_TLS_LEGACY_VERSION, RULE_GO_TLS_LEGACY_VERSION);
    if (content.includes("x509")) {
      const aliases = new Set(
        [...imports].filter(([, path]) => path === "crypto/x509").map(([name]) => name),
      );
      if (!imports.has("x509")) aliases.add("x509");
      dropShadowedAliases(aliases, sourceBindings(content, isCode));
      eachMatch(RE_GO_X509_PARSE, content, (m) => {
        const [, name, method] = m;
        if (!(name ? aliases.has(name) : x509Dot) || !isCode(m.index)) return;
        const algorithm = method.includes("PKCS1")
          ? "RSA"
          : method.endsWith("ECPrivateKey")
            ? "ECDSA"
            : "unknown";
        findings.push(
          findingFromRule(
            RULE_GO_X509_PARSE,
            { file, content, index: m.index, matchLength: m[0].length },
            { algorithm },
          ),
        );
      });
    }

    // Identifier-form golang-jwt signing methods (jwt.SigningMethodRS256, …).
    // Refine the umbrella "unknown" algorithm per match: m[1] is the RS/PS/ES
    // prefix (RS/PS → RSA, ES → ECDSA); when it is undefined the EdDSA branch
    // matched, so the family is EdDSA.
    eachMatch(RE_GO_JWT_SIGNINGMETHOD, content, (m) => {
      const algorithm: Finding["algorithm"] = m[1] === "ES" ? "ECDSA" : m[1] ? "RSA" : "EdDSA";
      findings.push(
        findingFromRule(
          RULE_GO_JWT_SIGNINGMETHOD,
          { file, content, index: m.index, matchLength: m[0].length },
          { algorithm },
        ),
      );
    });

    return findings;
  },
};

const SSH_ALGORITHMS = new Map<string, NonNullable<Finding["algorithm"]>>([
  ["KeyAlgoRSA", "RSA"],
  ["KeyAlgoRSASHA256", "RSA"],
  ["KeyAlgoRSASHA512", "RSA"],
  ["KeyAlgoDSA", "DSA"],
  ["KeyAlgoED25519", "EdDSA"],
  ["KeyAlgoSKED25519", "EdDSA"],
  ["KeyAlgoECDSA256", "ECDSA"],
  ["KeyAlgoECDSA384", "ECDSA"],
  ["KeyAlgoECDSA521", "ECDSA"],
  ["KeyAlgoSKECDSA256", "ECDSA"],
]);

/** Resolve only SSH signer APIs and host-key preferences on the imported
 * ClientConfig. Bare constants and arbitrary string lists are not evidence.
 */
export function goSshFindings(file: string, content: string, rule: RuleMeta): Finding[] {
  const findings: Finding[] = [];
  if (!content.includes(GO_SSH)) return findings;
  const isCode = codePosition(file, content);
  const { imports, sshDot } = goBindings(content, isCode);
  const aliases = new Set([...imports].filter(([, path]) => path === GO_SSH).map(([name]) => name));
  if (!sshDot && !aliases.size) return findings;
  const source = sourceBindings(content, isCode);
  if (!source) return findings;
  const { tokens, word, value } = source;

  dropShadowedAliases(aliases, source);
  function packageMember(i: number) {
    return word(i - 1) === "."
      ? aliases.has(word(i - 2)) && word(i - 3) !== "."
      : sshDot && word(i - 1) !== "func";
  }

  // Read a []string literal, or append(literal, constants...). Only typed
  // constants qualify here. Quoted SSH identifiers have their own detector.
  function preferences(start: number) {
    let pos = start;
    if (word(pos) !== "[" && word(pos) !== "append") pos = value(pos) ?? -1;
    if (pos < 0) return;
    const appending = word(pos) === "append" && word(pos + 1) === "(";
    if (appending) pos += 2;
    if (
      word(pos) !== "[" ||
      word(pos + 1) !== "]" ||
      word(pos + 2) !== "string" ||
      word(pos + 3) !== "{"
    )
      return;
    const families = new Set<NonNullable<Finding["algorithm"]>>();
    function constants(begin: number, end: number) {
      if (end - begin > 256) return false;
      for (let i = begin; i < end;) {
        if (word(i + 1) === ".") i += 2;
        const family = SSH_ALGORITHMS.get(word(i));
        if (!family || !packageMember(i)) return false;
        families.add(family);
        if (++i < end && word(i++) !== ",") return false;
      }
      return true;
    }
    const close = tokens[pos + 3].pair;
    if (!constants(pos + 4, close)) return;
    if (appending && (word(close + 1) !== "," || !constants(close + 2, tokens[pos - 1].pair)))
      return;
    const after = appending ? tokens[pos - 1].pair + 1 : close + 1;
    // A projection/slice or other computed expression may discard members.
    if (word(after) === "[" || word(after) === ".") return;
    return [...families];
  }

  for (let i = 0; i < tokens.length; i++) {
    const { offset: index, text } = tokens[i];
    const at = { file, content, index, matchLength: text.length };
    if (
      (text === "ParsePrivateKey" || text === "ParsePrivateKeyWithPassphrase") &&
      packageMember(i) &&
      word(i + 1) === "(" &&
      tokens[i + 1].pair > i + 2
    ) {
      findings.push(
        findingFromRule(rule, at, {
          title: "Go SSH signer loading",
          category: "signature",
          algorithm: "unknown",
          message:
            "Go parses a private key into an SSH signer. The key algorithm depends on the supplied material.",
          remediation:
            "Inventory the SSH signing key type and review the migration plan for public-key authentication.",
        }),
      );
    }
    if (text !== "HostKeyAlgorithms" || word(i + 1) !== ":") continue;
    const owner = tokens[i].scope - 1;
    if (word(owner) !== "ClientConfig" || !packageMember(owner)) continue;
    const families = preferences(i + 2);
    if (!families?.length) continue;
    findings.push(
      findingFromRule(rule, at, {
        title: "Go SSH host-key algorithm preferences",
        category: "signature",
        algorithm: families.length === 1 ? families[0] : "unknown",
        message:
          "SSH client configuration permits classical host-key signatures (" +
          families.join(", ") +
          "). The negotiated key is unknown.",
        remediation:
          "Review supported host-key signature algorithms on both ends of the SSH connection.",
      }),
    );
  }
  return findings;
}
