import { createPublicKey } from "node:crypto";
import type { AlgorithmFamily } from "./types.js";

export const PUBLIC_HEADER = /-----BEGIN (?:RSA )?PUBLIC KEY-----/g;

const FAMILIES = new Map<string, AlgorithmFamily>([
  ["rsa", "RSA"],
  ["rsa-pss", "RSA"],
  ["dsa", "DSA"],
  ["dh", "DH"],
  ["ed25519", "EdDSA"],
  ["ed448", "EdDSA"],
  ["x25519", "X25519"],
  ["x448", "X448"],
]);

// Limit each candidate before normalization, including in files with no footer.
// Never pass private or unrelated PEM data to the native key parser. The
// public DER must round-trip in full so a prefix or trailing data cannot win.
export function publicKeyInfo(
  content: string,
  header: string,
  from: number,
): { algorithm?: AlgorithmFamily; pqc?: string } | undefined {
  const input = content.slice(from, from + 16384);
  const end = input.indexOf("-");
  if (end < 0 || !input.startsWith(header.replace("BEGIN", "END"), end)) return;
  const body = input
    .slice(0, end)
    .replace(/\\n"[ \t]*\r?\n[ \t]*"/g, "")
    .replace(/(?:\\r)?\\n|[ \t\r\n]/g, "");
  if (!body || !/^[A-Za-z0-9+/]+={0,2}$/.test(body)) return;
  const key = Buffer.from(body, "base64");
  if (key.toString("base64") !== body) return;
  const type = header.includes("RSA ") ? "pkcs1" : "spki";
  try {
    const parsed = createPublicKey({ key, type, format: "der" });
    const name = parsed.asymmetricKeyType;
    if (!name || !parsed.export({ type, format: "der" }).equals(key)) return;
    if (/^(?:ml-kem|ml-dsa|slh-dsa)-/.test(name)) return { pqc: name };
    // Generic EC keys alone cannot tell us whether they're for ECDSA or ECDH.
    const algorithm = FAMILIES.get(name);
    if (algorithm) return { algorithm };
  } catch {
    // Unsupported, malformed or incomplete. Keep the generic marker finding.
  }
}
