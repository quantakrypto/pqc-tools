/**
 * Source-code detector for classical asymmetric cryptography in C# / .NET
 * (`System.Security.Cryptography`). Same lexical strategy as the other packs.
 * .NET exposes each algorithm through a factory (`RSA.Create()`,
 * `ECDsa.Create()`, `ECDiffieHellman.Create()`) or a concrete CSP/CNG class
 * (`RSACryptoServiceProvider`, `ECDsaCng`, …), all of which are precise signals.
 *
 * HNDL: RSA (keygen/encryption) and (EC)DH key agreement are harvest-now-
 * decrypt-later exposed (hndl:true); ECDSA/DSA signatures are hndl:false but
 * forgeable by a quantum attacker.
 */
import type { Detector, Finding, RuleMeta } from "../types.js";
import { codePosition } from "../comments.js";
import { CSHARP_EXTENSIONS, eachMatch, findingFromRule, hasExtension } from "../detect-utils.js";
import { CWE_BROKEN_CRYPTO, CWE_CERT_VALIDATION, CWE_WEAK_STRENGTH } from "../cwe.js";

// Insecure TLS configuration (.NET). Mirrors source.ts's tlsDetector split of a
// cert-verification-disabled rule (tls-reject-unauthorized) and a legacy-version
// rule (tls-legacy-version) for the equivalent C# idioms:
//   - DangerousAcceptAnyServerCertificateValidator / a custom
//     ServerCertificateCustomValidationCallback → accepts any cert (MITM).
//   - SslProtocols.Ssl3 / .Tls / .Tls11 → deprecated SSL 3.0 / TLS 1.0 / 1.1.
// `SslProtocols.Tls` (no suffix) is the legacy TLS 1.0 constant; `Tls12`/`Tls13`
// are excluded by the trailing \b (the following digit is a word char).
// Only the genuinely-permissive forms: the built-in accept-any validator, or a
// callback assigned an always-`true` lambda. A callback assigned a NAMED validator
// method is typically certificate PINNING (stricter than default) and must NOT fire.
// An accept-any server-certificate callback: the BouncyCastle helper, or a
// ServerCertificateCustomValidationCallback that unconditionally yields `true` — as an
// expression lambda (`=> true`), a block-body lambda (`=> { return true; }`), or a
// `delegate { return true; }`. Requiring a literal `true` (not just any `=>`) keeps
// certificate PINNING — which returns a comparison, `=> cert.Thumbprint == pinned` —
// from being flagged as a disabled validator.
const RE_CS_TLS_CERT_VALIDATION =
  /\bDangerousAcceptAnyServerCertificateValidator\b|ServerCertificateCustomValidationCallback\s*=\s*(?:[^;\n]{0,80}=>\s*(?:true\b|\{\s*return\s+true\b)|delegate\s*(?:\([^)]{0,80}\))?\s*\{\s*return\s+true\b)/g;
const RE_CS_TLS_LEGACY_VERSION = /\bSslProtocols\.(?:Tls|Tls11|Ssl3)\b/g;
// Identifier-form JWT/JOSE signature algorithms (audit F7). The quoted-string
// alg token ("RS256") is caught by the language-agnostic jwt-jose detector, but
// Microsoft.IdentityModel passes the alg as an IDENTIFIER, not a string literal:
// SecurityAlgorithms.RsaSha256 / SecurityAlgorithms.EcdsaSha256, and the
// `…Signature`-suffixed constants used in SigningCredentials (RsaSha256Signature).
const RE_CS_JWT_ALG = /\bSecurityAlgorithms\.(?:Rsa|Ecdsa)Sha(?:256|384|512)(?:Signature)?\b/g;
// BouncyCastle (Org.BouncyCastle) modern-curve and finite-field DH primitives,
// which System.Security.Cryptography does not expose directly. Each regex is
// anchored to the distinctive BouncyCastle class names for one family so it
// can't misfire on unrelated identifiers:
//   - Ed25519KeyPairGenerator / Ed25519Signer / Ed25519PrivateKeyParameters → EdDSA
//   - X25519KeyPairGenerator / X25519Agreement / X25519PrivateKeyParameters → X25519
//   - X448KeyPairGenerator / X448Agreement / X448PrivateKeyParameters → X448
//   - DHParametersGenerator / DHBasicAgreement / DH(Basic)KeyPairGenerator / DHParameters → DH
// The trailing \b keeps each token whole (e.g. Ed25519KeyGenerationParameters,
// X25519PublicKeyParameters and DHKeyGenerationParameters are NOT matched).
const RE_CS_BC_EDDSA = /\bEd25519(?:KeyPairGenerator|Signer|PrivateKeyParameters)\b/g;
const RE_CS_BC_X25519 = /\bX25519(?:KeyPairGenerator|Agreement|PrivateKeyParameters)\b/g;
const RE_CS_BC_X448 = /\bX448(?:KeyPairGenerator|Agreement|PrivateKeyParameters)\b/g;
const RE_CS_BC_DH =
  /\bDH(?:ParametersGenerator|BasicAgreement|BasicKeyPairGenerator|KeyPairGenerator|Parameters)\b/g;

const RULE_CS_RSA: RuleMeta = {
  id: "csharp-rsa",
  title: "C# RSA key/usage",
  description: "System.Security.Cryptography RSA.Create / RSACryptoServiceProvider / RSACng",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical RSA (.NET) is not quantum-safe and RSA encryption is HNDL-exposed.",
};
const RULE_CS_ECDSA: RuleMeta = {
  id: "csharp-ecdsa",
  title: "C# ECDSA signature",
  description: "System.Security.Cryptography ECDsa.Create / ECDsaCng or BouncyCastle ECDsaSigner",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "ECDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical ECDSA signing (.NET) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_CS_ECDH: RuleMeta = {
  id: "csharp-ecdh",
  title: "C# ECDH key agreement",
  description: "System.Security.Cryptography ECDiffieHellman.Create / ECDiffieHellmanCng",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Elliptic-curve Diffie-Hellman (.NET) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_CS_DSA: RuleMeta = {
  id: "csharp-dsa",
  title: "C# DSA key/signature",
  description: "System.Security.Cryptography DSA.Create / DSACryptoServiceProvider",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "DSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical DSA (.NET) is deprecated and forgeable by a quantum attacker.",
  remediation: "Rotate off DSA and migrate to ML-DSA-65 (FIPS 204).",
};
const RULE_CS_TLS_CERT: RuleMeta = {
  id: "csharp-tls-cert-validation",
  title: "C# TLS certificate verification disabled",
  description:
    "DangerousAcceptAnyServerCertificateValidator / ServerCertificateCustomValidationCallback override",
  category: "tls",
  severity: "high",
  confidence: "high",
  hndl: false,
  cwe: CWE_CERT_VALIDATION,
  message: "Accepting any server certificate disables TLS certificate verification (MITM risk).",
  remediation:
    "Remove the custom validator and verify certificates properly; prefer PQC-hybrid key exchange.",
};
const RULE_CS_TLS_LEGACY: RuleMeta = {
  id: "csharp-tls-legacy-version",
  title: "C# legacy TLS/SSL version pinned",
  description: "SslProtocols pinned to Ssl3 / TLS 1.0 / TLS 1.1",
  category: "tls",
  severity: "medium",
  confidence: "high",
  hndl: false,
  cwe: CWE_WEAK_STRENGTH,
  message:
    "SSL 3.0 / TLS 1.0 / TLS 1.1 are deprecated and insecure; require TLS 1.2+ (prefer 1.3).",
  remediation: "Use SslProtocols.Tls13 (or Tls12) and prefer PQC-hybrid key exchange.",
};
const RULE_CS_JWT_ALG: RuleMeta = {
  id: "csharp-jwt-alg",
  title: "C# identifier-form JWT/JOSE algorithm",
  description: "Microsoft.IdentityModel SecurityAlgorithms.RsaSha* / EcdsaSha*",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "unknown",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "A classical JWT/JOSE signature algorithm (.NET, identifier form) is used, forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204); track IETF PQC JOSE/COSE algorithms",
};
const RULE_CS_BC_EDDSA: RuleMeta = {
  id: "csharp-bouncycastle-eddsa",
  title: "C# Ed25519 signature (BouncyCastle)",
  description:
    "Org.BouncyCastle Ed25519KeyPairGenerator / Ed25519Signer / Ed25519PrivateKeyParameters",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical Ed25519 signing (BouncyCastle) is forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_CS_BC_X25519: RuleMeta = {
  id: "csharp-bouncycastle-x25519",
  title: "C# X25519 key agreement (BouncyCastle)",
  description:
    "Org.BouncyCastle X25519KeyPairGenerator / X25519Agreement / X25519PrivateKeyParameters",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X25519 Diffie-Hellman key agreement (BouncyCastle) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_CS_BC_X448: RuleMeta = {
  id: "csharp-bouncycastle-x448",
  title: "C# X448 key agreement (BouncyCastle)",
  description: "Org.BouncyCastle X448KeyPairGenerator / X448Agreement / X448PrivateKeyParameters",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "X448",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "X448 Diffie-Hellman key agreement (BouncyCastle) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_CS_BC_DH: RuleMeta = {
  id: "csharp-bouncycastle-dh",
  title: "C# finite-field Diffie-Hellman (BouncyCastle)",
  description:
    "Org.BouncyCastle DHParametersGenerator / DHBasicAgreement / DHKeyPairGenerator / DHParameters",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "DH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Finite-field Diffie-Hellman (BouncyCastle) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};

// Match aliases against the exact .NET namespace, including aliases that
// shadow a conventional provider name. Keep factory and constructor forms
// separate so a user-defined class with a similar name stays out of the report.
const CS_FACTORIES = new Map<string, RuleMeta>([
  ["RSA", RULE_CS_RSA],
  ["ECDsa", RULE_CS_ECDSA],
  ["ECDiffieHellman", RULE_CS_ECDH],
  ["DSA", RULE_CS_DSA],
]);
const CS_PROVIDERS = new Map<string, RuleMeta>([
  ["RSACng", RULE_CS_RSA],
  ["RSAOpenSsl", RULE_CS_RSA],
  ["RSACryptoServiceProvider", RULE_CS_RSA],
  ["ECDsaCng", RULE_CS_ECDSA],
  ["ECDsaOpenSsl", RULE_CS_ECDSA],
  ["ECDiffieHellmanCng", RULE_CS_ECDH],
  ["ECDiffieHellmanOpenSsl", RULE_CS_ECDH],
  ["DSACng", RULE_CS_DSA],
  ["DSAOpenSsl", RULE_CS_DSA],
  ["DSACryptoServiceProvider", RULE_CS_DSA],
]);
const DOTNET_PREFIX = "System.Security.Cryptography.";
const BC_SIGNERS = "Org.BouncyCastle.Crypto.Signers";
function csharpBindings(content: string, isCode: (offset: number) => boolean) {
  const aliases = new Map<string, string>();
  let bc = false;
  eachMatch(/\busing\s+(?:(\w+)\s*=\s*)?(?:global::)?([\w.]+)\s*;/g, content, (m) => {
    if (!isCode(m.index)) return;
    if (m[1]) aliases.set(m[1], m[2]);
    else if (m[2] === BC_SIGNERS) bc = true;
  });
  return (name: string, factory: boolean) => {
    const qualified = aliases.get(name) ?? name;
    if (
      !factory &&
      (qualified === BC_SIGNERS + ".ECDsaSigner" || (bc && qualified === "ECDsaSigner"))
    )
      return RULE_CS_ECDSA;
    const type = qualified.startsWith(DOTNET_PREFIX)
      ? qualified.slice(DOTNET_PREFIX.length)
      : qualified;
    return (factory ? CS_FACTORIES : CS_PROVIDERS).get(type);
  };
}

/** Detects classical asymmetric crypto in C# (System.Security.Cryptography). */
export const csharpDetector: Detector = {
  id: "csharp-crypto",
  description:
    "Classical asymmetric crypto (System.Security.Cryptography) and insecure TLS config in C#/.NET",
  scope: "source",
  language: "csharp",
  rules: [
    RULE_CS_RSA,
    RULE_CS_ECDSA,
    RULE_CS_ECDH,
    RULE_CS_DSA,
    RULE_CS_TLS_CERT,
    RULE_CS_TLS_LEGACY,
    RULE_CS_JWT_ALG,
    RULE_CS_BC_EDDSA,
    RULE_CS_BC_X25519,
    RULE_CS_BC_X448,
    RULE_CS_BC_DH,
  ],
  appliesTo: (f) => hasExtension(f, CSHARP_EXTENSIONS),
  detect({ file, content }): Finding[] {
    const findings: Finding[] = [];
    const add = (re: RegExp, rule: RuleMeta) =>
      eachMatch(re, content, (m) =>
        findings.push(
          findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
        ),
      );
    const isCode = codePosition(file, content);
    const resolve = csharpBindings(content, isCode);
    eachMatch(
      /\bnew\s+(?:global::)?([\w.]+)\s*\(|(?<![\w.])(?:global::)?([\w.]+)\s*\.\s*Create\s*\(/g,
      content,
      (m) => {
        const rule = resolve(m[1] ?? m[2], !!m[2]);
        if (rule && isCode(m.index))
          findings.push(
            findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
          );
      },
    );

    add(RE_CS_TLS_CERT_VALIDATION, RULE_CS_TLS_CERT);
    add(RE_CS_TLS_LEGACY_VERSION, RULE_CS_TLS_LEGACY);
    // Identifier-form JWT/JOSE signature algorithms (Microsoft.IdentityModel).
    add(RE_CS_JWT_ALG, RULE_CS_JWT_ALG);
    // BouncyCastle (Org.BouncyCastle) curve / finite-field DH primitives that
    // System.Security.Cryptography does not expose directly.
    add(RE_CS_BC_EDDSA, RULE_CS_BC_EDDSA);
    add(RE_CS_BC_X25519, RULE_CS_BC_X25519);
    add(RE_CS_BC_X448, RULE_CS_BC_X448);
    add(RE_CS_BC_DH, RULE_CS_BC_DH);
    return findings;
  },
};
