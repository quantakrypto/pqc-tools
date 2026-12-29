/**
 * Source-code detector for classical asymmetric cryptography in Ruby. Ruby's
 * asymmetric crypto is almost entirely `OpenSSL::PKey::{RSA,EC,DSA,DH}`, which
 * makes the signals precise. Lexical, same strategy as the other packs. Beyond
 * keygen it also covers RSA public-key encryption on a loaded key, DH key
 * agreement, the type-agnostic `OpenSSL::PKey.read` loader, Ed25519 key
 * generation, and disabled TLS peer verification (`VERIFY_NONE`).
 *
 * HNDL: RSA (keygen/encryption) and (EC)DH key agreement are harvest-now-
 * decrypt-later exposed (hndl:true); DSA / Ed25519 signatures are hndl:false but
 * forgeable. `OpenSSL::PKey::EC` is ambiguous (feeds ECDSA + ECDH), so it is
 * classified conservatively as key-exchange-capable (hndl:true) unless the
 * bound key is only seen signing or verifying; `OpenSSL::PKey.read` loads a key of unknown type and is
 * likewise treated conservatively.
 */
import type { Detector, Finding, RuleMeta } from "../types.js";
import { codePosition } from "../comments.js";
import { RUBY_EXTENSIONS, eachMatch, findingFromRule, hasExtension } from "../detect-utils.js";
import { CWE_BROKEN_CRYPTO, CWE_CERT_VALIDATION } from "../cwe.js";

const RE_RB_RSA = /\bOpenSSL::PKey::RSA\.(?:new|generate)\s*\(/g;
const RE_RB_EC = /\bOpenSSL::PKey::EC\.(?:new|generate)\s*\(/g;
const RE_RB_DSA = /\bOpenSSL::PKey::DSA\.(?:new|generate)\s*\(/g;
const RE_RB_DH = /\bOpenSSL::PKey::DH\.new\s*\(/g;
// RSA public-key encryption on an already-loaded key (audit F4-ruby / F9).
const RE_RB_RSA_CRYPT = /\.public_encrypt\b|\.private_decrypt\b/g;
// Finite-field DH shared-secret agreement.
const RE_RB_DH_AGREE = /\bdh_compute_key\s*\(/g;
// Type-agnostic key loader — could be RSA/EC/DSA/DH (conservative).
const RE_RB_PKEY_READ = /\bOpenSSL::PKey\.read\s*\(/g;
// Named key generation or an OpenSSL class lookup followed by construction.
const RE_RB_FACTORY =
  /(?<![\w:.])(?:::)?OpenSSL::PKey\s*\.\s*(generate_key|const_get)\s*\(\s*(?:(["'])(\w+)\2|([a-z_]\w*))\s*(?=[,)])/g;
// `ed25519` gem — Ed25519::SigningKey / VerifyKey (signature keys).
const RE_RB_ED25519_GEM = /\bEd25519::(?:SigningKey|VerifyKey)\b/g;
// `rbnacl` (libsodium) — Curve25519/X25519 key agreement: PrivateKey, Box, GroupElement.
const RE_RB_RBNACL = /\bRbNaCl::(?:PrivateKey|Box|GroupElement)\b/g;
// TLS peer verification disabled (mirrors the JS tlsDetector rejectUnauthorized rule).
const RE_RB_TLS_VERIFY_NONE = /\bOpenSSL::SSL::VERIFY_NONE\b/g;

const RULE_RB_RSA: RuleMeta = {
  id: "ruby-rsa",
  title: "Ruby RSA key/usage",
  description: "OpenSSL::PKey::RSA.new / .generate",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical RSA (Ruby/OpenSSL) is not quantum-safe and RSA encryption is HNDL-exposed.",
};
const RULE_RB_EC: RuleMeta = {
  id: "ruby-ec",
  title: "Ruby EC key generation",
  description: "OpenSSL::PKey::EC.new / .generate",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "ECDH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Generates a classical EC key pair (Ruby/OpenSSL). EC keys feed BOTH ECDSA signatures and ECDH key agreement; the ECDH path is harvest-now-decrypt-later exposed.",
  remediation:
    "For key agreement: hybrid X25519MLKEM768 (ML-KEM-768). For signatures: ML-DSA-65 (FIPS 204).",
};
const RULE_RB_ECDSA: RuleMeta = {
  id: "ruby-ecdsa",
  title: "Ruby ECDSA signature",
  description: "OpenSSL::PKey::EC signing or verification",
  category: "signature",
  severity: "high",
  confidence: "medium",
  algorithm: "ECDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Uses an OpenSSL EC key for classical ECDSA signing or verification.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_RB_DSA: RuleMeta = {
  id: "ruby-dsa",
  title: "Ruby DSA key/signature",
  description: "OpenSSL::PKey::DSA.new / .generate",
  category: "signature",
  severity: "high",
  confidence: "high",
  algorithm: "DSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Classical DSA (Ruby/OpenSSL) is deprecated and forgeable by a quantum attacker.",
  remediation: "Rotate off DSA and migrate to ML-DSA-65 (FIPS 204).",
};
const RULE_RB_DH: RuleMeta = {
  id: "ruby-dh",
  title: "Ruby Diffie-Hellman key exchange",
  description: "OpenSSL::PKey::DH.new",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "DH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Finite-field Diffie-Hellman (Ruby/OpenSSL) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_RB_RSA_CRYPT: RuleMeta = {
  id: "ruby-rsa-crypt",
  title: "Ruby RSA public-key encryption",
  description: "OpenSSL::PKey::RSA#public_encrypt / #private_decrypt",
  category: "kem",
  severity: "high",
  confidence: "high",
  algorithm: "RSA",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "RSA public-key encryption/decryption (Ruby/OpenSSL) is harvest-now-decrypt-later exposed.",
};
const RULE_RB_DH_AGREE: RuleMeta = {
  id: "ruby-dh-agree",
  title: "Ruby Diffie-Hellman key agreement",
  description: "OpenSSL DH compute_key shared-secret agreement",
  category: "key-exchange",
  severity: "high",
  confidence: "high",
  algorithm: "DH",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Finite-field Diffie-Hellman key agreement (Ruby/OpenSSL) is broken by Shor's algorithm (harvest-now-decrypt-later).",
};
const RULE_RB_PKEY_READ: RuleMeta = {
  id: "ruby-pkey-read",
  title: "Ruby PKey loaded from serialized key",
  description: "OpenSSL::PKey.read (type-agnostic key loader)",
  category: "key-exchange",
  severity: "high",
  confidence: "medium",
  algorithm: "unknown",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Loads a classical asymmetric key of unknown type (RSA/EC/DSA/DH) via OpenSSL::PKey.read. Treated conservatively as key-exchange-capable (harvest-now-decrypt-later).",
  remediation:
    "For key agreement: hybrid X25519MLKEM768 (ML-KEM-768). For signatures: ML-DSA-65 (FIPS 204).",
};
const RULE_RB_ED25519: RuleMeta = {
  id: "ruby-ed25519",
  title: "Ruby Ed25519 key generation",
  description: 'OpenSSL::PKey.generate_key("ED25519")',
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Generates an Ed25519 signing key (Ruby/OpenSSL) — modern but classical, and forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_RB_ED25519_GEM: RuleMeta = {
  id: "ruby-ed25519-gem",
  title: "Ruby Ed25519 signature (ed25519 gem)",
  description: "ed25519 gem Ed25519::SigningKey / Ed25519::VerifyKey",
  category: "signature",
  severity: "low",
  confidence: "high",
  algorithm: "EdDSA",
  hndl: false,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Ed25519 signing/verification via the `ed25519` gem — modern but classical, and forgeable by a quantum attacker.",
  remediation: "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205)",
};
const RULE_RB_X25519: RuleMeta = {
  id: "ruby-x25519",
  title: "Ruby OpenSSL X25519 key agreement",
  description: 'OpenSSL::PKey.generate_key("X25519")',
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message: "Generates an X25519 key for classical key agreement (Ruby/OpenSSL).",
};
const RULE_RB_X448: RuleMeta = {
  ...RULE_RB_X25519,
  id: "ruby-x448",
  title: "Ruby OpenSSL X448 key agreement",
  description: 'OpenSSL::PKey.generate_key("X448")',
  algorithm: "X448",
  message: "Generates an X448 key for classical key agreement (Ruby/OpenSSL).",
};
const RULE_RB_RBNACL: RuleMeta = {
  id: "ruby-rbnacl",
  title: "Ruby X25519 key agreement (rbnacl)",
  description: "rbnacl (libsodium) RbNaCl::PrivateKey / Box / GroupElement",
  category: "key-exchange",
  severity: "medium",
  confidence: "high",
  algorithm: "X25519",
  hndl: true,
  cwe: CWE_BROKEN_CRYPTO,
  message:
    "Curve25519/X25519 key agreement via the `rbnacl` gem (libsodium) — modern but classical key agreement, harvest-now-decrypt-later exposed.",
};
const RULE_RB_TLS_VERIFY_NONE: RuleMeta = {
  id: "ruby-tls-verify-none",
  title: "Ruby TLS certificate verification disabled",
  description: "OpenSSL::SSL::VERIFY_NONE",
  category: "tls",
  severity: "high",
  confidence: "high",
  hndl: false,
  cwe: CWE_CERT_VALIDATION,
  message: "OpenSSL::SSL::VERIFY_NONE disables TLS peer certificate verification (MITM risk).",
  remediation: "Use OpenSSL::SSL::VERIFY_PEER and verify the certificate chain.",
};

const KEY_CLASSES = new Map<string, RuleMeta>([
  ["RSA", RULE_RB_RSA],
  ["DSA", RULE_RB_DSA],
  ["EC", RULE_RB_EC],
  ["DH", RULE_RB_DH],
]);
const NAMED_KEYS = new Map<string, RuleMeta>([
  ...KEY_CLASSES,
  ["X25519", RULE_RB_X25519],
  ["X448", RULE_RB_X448],
  ["ED25519", RULE_RB_ED25519],
]);

// Resolve one adjacent assignment of the form name = TABLE.fetch(:key).join.
// The table must be a closed, frozen literal of symbol/word arrays. Never
// interpret Ruby expressions or follow values across arbitrary statements.
function registryName(
  content: string,
  call: number,
  variable: string,
  isCode: (position: number) => boolean,
) {
  const before = content.slice(Math.max(0, call - 512), call);
  const read =
    /(?<![\w@.$:])([a-z_]\w*)\s*=\s*([A-Z]\w*)\s*\.\s*fetch\s*\(\s*:(\w+)\s*\)\s*\.\s*join(?:\(\s*\))?[ \t]*(?:\r?\n|;)\s*(?:return\s+|[a-z_]\w*\s*=\s*)?$/.exec(
      before,
    );
  if (!read || read[1] !== variable) return;
  const at = call - read[0].length;
  if (!isCode(at)) return;
  const start = Math.max(0, at - 8192);
  const prefix = content.slice(start, at);
  let literal: string | undefined;
  let method = false;
  for (const token of prefix.matchAll(/(?<![\w:.@$])(?:class|module|def|end|[A-Z]\w*)\b/g)) {
    if (!isCode(start + token.index)) continue;
    // Keep module constants across sibling methods. Discard them at a
    // namespace boundary, or when block nesting becomes ambiguous.
    if (token[0] === "def") {
      method = true;
      continue;
    }
    if (token[0] === "class" || token[0] === "module" || token[0] === "end") {
      if (token[0] !== "end" || !method) literal = undefined;
      method = false;
      continue;
    }
    if (token[0] !== read[2]) continue;
    const tail = prefix.slice(token.index + token[0].length);
    // A frozen hash may contain mutable arrays. Any other intervening use
    // could have changed an entry, so keep only plain reads.
    if (/^\s*\.\s*fetch\s*\(\s*:\w+\s*\)\s*\.\s*join(?:\(\s*\))?[ \t]*(?=[;\r\n]|$)/.test(tail))
      continue;
    literal = method
      ? undefined
      : /^\s*=\s*\{([^{}]{1,2048})\}\s*\.\s*freeze[ \t]*(?=[;\r\n]|$)/.exec(tail)?.[1];
  }
  if (!literal) return;
  const entries = new Map<string, string>();
  for (const field of literal.replace(/,\s*$/, "").split(",")) {
    const item = /^\s*(\w+)\s*:\s*%[iw]\[([A-Za-z0-9\s]+)\]\s*$/.exec(field);
    if (!item || entries.has(item[1])) return;
    entries.set(item[1], item[2].replace(/\s+/g, ""));
  }
  return entries.get(read[3]);
}

// Follow direct assignments only. Instance variables survive method changes
// in a class. Reassignments and new scopes invalidate previous bindings.
function ecSignatures(content: string, isCode: (index: number) => boolean) {
  const locals = new Map<string, number>();
  const fields = new Map<string, number>();
  const signing = new Set<number>();
  const agreement = new Set<number>();
  const calls: RegExpExecArray[] = [];
  const tokens =
    /\b(class|module|def)\s+|(?<![\w@.$])(@?[a-z_]\w*)\s*(?:=(?![=>~])\s*(OpenSSL::PKey::EC\.(?:new|generate)\s*\()?|\.\s*(sign|verify|derive|dh_compute_key)\s*\()/g;
  for (const m of content.matchAll(tokens)) {
    if (!isCode(m.index)) continue;
    const [, scope, name, constructor, method] = m;
    if (scope) {
      locals.clear();
      if (scope !== "def") fields.clear();
      continue;
    }
    const bindings = name.startsWith("@") ? fields : locals;
    if (!method) {
      if (constructor) bindings.set(name, m.index + m[0].length - constructor.length);
      else bindings.delete(name);
      continue;
    }
    const key = bindings.get(name);
    if (key === undefined) continue;
    if (method === "sign" || method === "verify") {
      signing.add(key);
      calls.push(m);
    } else agreement.add(key);
  }
  for (const key of agreement) signing.delete(key);
  return { signing, calls };
}

/** Detects classical asymmetric crypto in Ruby (OpenSSL::PKey). */
export const rubyDetector: Detector = {
  id: "ruby-crypto",
  description: "Classical asymmetric crypto in Ruby (OpenSSL::PKey::{RSA,EC,DSA,DH})",
  scope: "source",
  language: "ruby",
  rules: [
    RULE_RB_RSA,
    RULE_RB_EC,
    RULE_RB_ECDSA,
    RULE_RB_DSA,
    RULE_RB_DH,
    RULE_RB_RSA_CRYPT,
    RULE_RB_DH_AGREE,
    RULE_RB_PKEY_READ,
    RULE_RB_ED25519,
    RULE_RB_X25519,
    RULE_RB_X448,
    RULE_RB_ED25519_GEM,
    RULE_RB_RBNACL,
    RULE_RB_TLS_VERIFY_NONE,
  ],
  appliesTo: (f) => hasExtension(f, RUBY_EXTENSIONS),
  detect({ file, content }): Finding[] {
    const findings: Finding[] = [];
    const add = (re: RegExp, rule: RuleMeta) =>
      eachMatch(re, content, (m) =>
        findings.push(
          findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
        ),
      );
    const isCode = codePosition(file, content);
    add(RE_RB_RSA, RULE_RB_RSA);
    if (content.includes("OpenSSL::PKey::EC.")) {
      const { signing, calls } = ecSignatures(content, isCode);
      eachMatch(RE_RB_EC, content, (m) => {
        if (!isCode(m.index)) return;
        const rule = signing.has(m.index) ? RULE_RB_ECDSA : RULE_RB_EC;
        findings.push(
          findingFromRule(rule, { file, content, index: m.index, matchLength: m[0].length }),
        );
      });
      for (const m of calls) {
        findings.push(
          findingFromRule(RULE_RB_ECDSA, {
            file,
            content,
            index: m.index,
            matchLength: m[0].length,
          }),
        );
      }
    }
    add(RE_RB_DSA, RULE_RB_DSA);
    add(RE_RB_DH, RULE_RB_DH);
    add(RE_RB_RSA_CRYPT, RULE_RB_RSA_CRYPT);
    add(RE_RB_DH_AGREE, RULE_RB_DH_AGREE);
    add(RE_RB_PKEY_READ, RULE_RB_PKEY_READ);
    eachMatch(RE_RB_FACTORY, content, (m) => {
      if (!isCode(m.index)) return;
      let matchLength = m[0].length;
      const byClass = m[1] === "const_get";
      if (byClass) {
        const suffix = content.slice(m.index + matchLength, m.index + matchLength + 128);
        const constructor = /^\)\s*\.\s*(?:new|generate)\s*\(/.exec(suffix);
        if (!constructor) return;
        matchLength += constructor[0].length;
      }
      const name = m[3] ?? registryName(content, m.index, m[4], isCode);
      if (!name) return;
      const rule = byClass ? KEY_CLASSES.get(name) : NAMED_KEYS.get(name.toUpperCase());
      if (rule)
        findings.push(
          findingFromRule(
            rule,
            { file, content, index: m.index, matchLength },
            m[4] ? { confidence: "medium" } : {},
          ),
        );
    });
    add(RE_RB_ED25519_GEM, RULE_RB_ED25519_GEM);
    add(RE_RB_RBNACL, RULE_RB_RBNACL);
    add(RE_RB_TLS_VERIFY_NONE, RULE_RB_TLS_VERIFY_NONE);
    return findings;
  },
};
