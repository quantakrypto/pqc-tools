/**
 * Config / certificate detector: finds PEM-encoded cryptographic material in
 * any text file (source, config, .pem, .key, .crt, .env, …). This catches
 * embedded private keys and X.509 certificates regardless of language.
 *
 * Every rule's metadata lives in the {@link RuleMeta} declaration below (the
 * catalog entry); `detect()` builds findings straight from it via
 * `findingFromRule`. All PEM findings are high-confidence exact-marker matches.
 */
import { PUBLIC_HEADER, publicKeyInfo } from "../public-key.js";
import type { Detector, Finding, RuleMeta } from "../types.js";
import { eachMatch, findingFromRule } from "../detect-utils.js";
import { CWE_BROKEN_CRYPTO, CWE_HARDCODED_KEY } from "../cwe.js";

/** A PEM rule: its catalog metadata plus the begin-marker regex that triggers it. */
interface PemRule {
  /** Regex matching the PEM begin marker. */
  re: RegExp;
  meta: RuleMeta;
}

const PEM_RULES: PemRule[] = [
  {
    re: /-----BEGIN RSA PRIVATE KEY-----/g,
    meta: {
      id: "pem-rsa-private-key",
      title: "RSA private key (PEM)",
      description: "PKCS#1 RSA private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "RSA",
      hndl: true,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message: "Embedded RSA private key (PKCS#1 PEM); classical and not quantum-safe.",
      remediation: "Migrate to ML-DSA / ML-KEM keys and remove embedded private keys from source.",
    },
  },
  {
    re: /-----BEGIN EC PRIVATE KEY-----/g,
    meta: {
      id: "pem-ec-private-key",
      title: "EC private key (PEM)",
      description: "SEC1 EC private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "ECDSA",
      hndl: true,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message: "Embedded EC private key (SEC1 PEM); classical ECDSA/ECDH key, not quantum-safe.",
      remediation:
        "Migrate to ML-DSA (FIPS 204) for signatures or hybrid X25519MLKEM768 for key agreement; remove embedded private keys from source.",
    },
  },
  {
    re: /-----BEGIN DSA PRIVATE KEY-----/g,
    meta: {
      id: "pem-dsa-private-key",
      title: "DSA private key (PEM)",
      description: "DSA private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "DSA",
      hndl: false,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message:
        "Embedded DSA private key (PEM); classical, already deprecated, and not quantum-safe.",
      remediation: "Rotate immediately (DSA is deprecated) and migrate to ML-DSA-65 (FIPS 204).",
    },
  },
  {
    re: /-----BEGIN OPENSSH PRIVATE KEY-----/g,
    meta: {
      id: "pem-openssh-private-key",
      title: "OpenSSH private key",
      description: "OpenSSH private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "unknown",
      hndl: true,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message: "Embedded OpenSSH private key (RSA/ECDSA/Ed25519); classical and not quantum-safe.",
      remediation:
        "Rotate the key; plan migration to PQC-capable SSH (prefer the mlkem768x25519-sha256 KEX, OpenSSH 10's default since Apr 2025).",
    },
  },
  {
    re: /-----BEGIN PGP PRIVATE KEY BLOCK-----/g,
    meta: {
      id: "pem-pgp-private-key",
      title: "PGP/GPG private key block",
      description: "OpenPGP private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "unknown",
      hndl: true,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message:
        "Embedded PGP/GPG private key block (RSA/ECDSA/EdDSA/ElGamal); classical and not quantum-safe.",
      remediation: "Rotate the key; track OpenPGP PQC drafts for migration.",
    },
  },
  {
    re: /-----BEGIN PGP MESSAGE-----/g,
    meta: {
      id: "pem-pgp-message",
      title: "PGP/GPG encrypted message",
      description: "OpenPGP encrypted message block",
      category: "certificate",
      severity: "low",
      confidence: "high",
      algorithm: "unknown",
      hndl: true,
      cwe: CWE_BROKEN_CRYPTO,
      message:
        "Embedded PGP/GPG message; likely encrypted with classical RSA/ElGamal (harvest-now-decrypt-later).",
      remediation: "Re-encrypt with PQC-capable tooling as OpenPGP PQC profiles mature.",
    },
  },
  {
    re: /-----BEGIN (?:ENCRYPTED )?PRIVATE KEY-----/g,
    meta: {
      id: "pem-pkcs8-private-key",
      title: "Private key (PKCS#8 PEM)",
      description: "PKCS#8 private key block",
      category: "certificate",
      severity: "critical",
      confidence: "high",
      algorithm: "unknown",
      hndl: true,
      cwe: CWE_HARDCODED_KEY,
      sensitive: true,
      message: "Embedded PKCS#8 private key; likely classical RSA/EC, not quantum-safe.",
      remediation: "Migrate to PQC keys and remove embedded private keys from source.",
    },
  },
  {
    re: /-----BEGIN CERTIFICATE-----/g,
    meta: {
      id: "pem-certificate",
      title: "X.509 certificate (PEM)",
      description: "X.509 certificate block",
      category: "certificate",
      severity: "low",
      confidence: "high",
      algorithm: "unknown",
      hndl: false,
      cwe: CWE_BROKEN_CRYPTO,
      message: "Embedded X.509 certificate; almost certainly signed with classical RSA/ECDSA.",
      remediation: "Plan re-issuance with PQC-capable CAs as ML-DSA certificate profiles mature.",
    },
  },
  {
    re: PUBLIC_HEADER,
    meta: {
      id: "pem-public-key",
      title: "Embedded public key (PEM)",
      description: "SubjectPublicKeyInfo / PKCS#1 RSA public key block",
      category: "certificate",
      severity: "low",
      confidence: "high",
      algorithm: "unknown",
      hndl: false,
      cwe: CWE_BROKEN_CRYPTO,
      message:
        "Embedded public key. Confirm the algorithm and intended use before selecting a migration path.",
      remediation:
        "Check the key type and verify whether the consuming application supports a post-quantum replacement.",
    },
  },
  {
    re: /-----BEGIN DH PARAMETERS-----/g,
    meta: {
      id: "pem-dh-parameters",
      title: "Diffie-Hellman parameters (PEM)",
      description: "Finite-field DH group parameters block",
      category: "key-exchange",
      severity: "medium",
      confidence: "high",
      algorithm: "DH",
      hndl: true,
      cwe: CWE_BROKEN_CRYPTO,
      message:
        "Embedded finite-field Diffie-Hellman parameters; classical DH key exchange is harvest-now-decrypt-later exposed.",
      remediation: "Migrate key exchange to hybrid X25519MLKEM768 (ML-KEM-768).",
    },
  },
  {
    re: /-----BEGIN (?:NEW )?CERTIFICATE REQUEST-----/g,
    meta: {
      id: "pem-cert-request",
      title: "Certificate signing request (PEM)",
      description: "PKCS#10 certificate request block",
      category: "certificate",
      severity: "low",
      confidence: "high",
      algorithm: "unknown",
      hndl: false,
      cwe: CWE_BROKEN_CRYPTO,
      message:
        "Embedded PKCS#10 CSR; carries a classical public key and will be signed with classical crypto.",
      remediation: "Re-generate with PQC keys as PQC-capable CAs mature.",
    },
  },
];

/**
 * True when what follows the begin marker looks like a REAL PEM block rather than a
 * `-----BEGIN …-----` header STRING LITERAL (as appears in PEM parsers, tests, and
 * i18n messages). `from` points just past the begin marker. Three accepting signals:
 *
 *  (a) a full LINE of base64 (≥24 chars, optional `=` padding) — real multi-line PEM
 *      bodies are line-wrapped base64; requiring the whole line to be base64 stops a
 *      long camelCase identifier on a code line from validating a bare header constant.
 *  (b) an ESCAPED-newline base64 run (`\n<base64>`, a LITERAL backslash-n) — a key
 *      embedded in a single-line JSON/.env string (GCP service accounts, `PRIVATE_KEY=
 *      "…\n…"`), whose body can run past the window before its `-----END`. The literal
 *      `\n` escape distinguishes it from a source constant, which has a REAL newline.
 *  (c) a matching `-----END …-----` marker with NO double-quote between it and the
 *      begin marker. This admits short/placeholder bodies (`x`, `abc`, `MIIB` in tests)
 *      while rejecting a parser's PAIRED header/footer constants, whose intervening
 *      `";` … `= "` always contains a `"` — a char a real PEM body never holds.
 */
function hasBase64Body(content: string, from: number): boolean {
  const window = content.slice(from, from + 800);
  if (/^[ \t]*[A-Za-z0-9+/]{24,}={0,2}[ \t]*$/m.test(window)) return true;
  if (/\\n[A-Za-z0-9+/]{24,}/.test(window)) return true;
  // C headers often split escaped PEM lines across adjacent string literals.
  if (/^\\n"\s*"[A-Za-z0-9+/]{24,}/.test(window)) return true;
  const end = window.search(/-----END [A-Z0-9 ]+-----/);
  return end >= 0 && !window.slice(0, end).includes('"');
}

/** Detects PEM key/certificate material in arbitrary files. */
export const pemDetector: Detector = {
  id: "pem-material",
  description: "PEM-encoded private keys and X.509 certificates in any file",
  scope: "config",
  language: "any",
  rules: PEM_RULES.map((r) => r.meta),
  // Applies to every text file; the walker already filters out binaries.
  appliesTo: () => true,
  detect({ file, content }): Finding[] {
    // Fast reject: only proceed if a PEM header is present at all.
    if (!content.includes("-----BEGIN ")) return [];

    const findings: Finding[] = [];
    for (const rule of PEM_RULES) {
      eachMatch(rule.re, content, (m) => {
        // Require an actual base64 body after the marker, so a bare
        // `-----BEGIN RSA PRIVATE KEY-----` string literal in a PEM parser / test /
        // i18n message does NOT get reported as an embedded key. A real PEM block has
        // a run of base64 within the next few hundred chars.
        if (!hasBase64Body(content, m.index + m[0].length)) return;
        const key =
          rule.meta.id === "pem-public-key"
            ? publicKeyInfo(content, m[0], m.index + m[0].length)
            : undefined;
        if (key?.pqc) return; // Recorded by inventoryFile without a classical finding.
        findings.push(
          findingFromRule(
            rule.meta,
            {
              file,
              content,
              index: m.index,
              matchLength: m[0].length,
            },
            key?.algorithm
              ? {
                  algorithm: key.algorithm,
                  message: `Embedded ${key.algorithm} public key. Confirm where the corresponding key pair is used.`,
                }
              : undefined,
          ),
        );
      });
    }
    return findings;
  },
};
