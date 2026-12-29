/**
 * CBOM (Cryptographic Bill of Materials) export — CycloneDX 1.6 with
 * `cryptographic-asset` components. Turns a {@link ScanResult} into a
 * machine-readable inventory of both findings and independently observed assets,
 * for compliance / supply-chain tooling.
 *
 * Reference: CycloneDX 1.6 cryptography properties
 * (https://cyclonedx.org/capabilities/cbom/). Each finding is classified into
 * its CycloneDX `assetType` — `algorithm` (usage), `certificate` (X.509),
 * `related-crypto-material` (private/public key material), or `protocol` (TLS) —
 * and we emit one `cryptographic-asset` component per distinct
 * (assetType, algorithm, discriminator), with occurrence evidence pointing back
 * at the scan. Every asset carries the quantum posture flags.
 */
import { createHash } from "node:crypto";

import type {
  Finding,
  FindingCategory,
  InventoryAsset,
  ScanResult,
  SourceLocation,
} from "./types.js";
import { VERSION } from "./version.js";

/** A CycloneDX 1.6 cryptographic bill of materials (kept permissive). */
export interface CycloneDxBom {
  bomFormat: "CycloneDX";
  specVersion: "1.6";
  serialNumber: string;
  version: number;
  metadata: Record<string, unknown>;
  components: CbomComponent[];
}

/** A single CycloneDX `cryptographic-asset` component. */
export interface CbomComponent {
  type: "cryptographic-asset";
  "bom-ref": string;
  name: string;
  cryptoProperties: Record<string, unknown>;
  /** CycloneDX component name/value properties (carries the quantum posture flags). */
  properties?: { name: string; value: string }[];
  evidence?: Record<string, unknown>;
}

/** CycloneDX cryptographic primitive for a finding category (algorithm assets only). */
function primitiveFor(category: FindingCategory): string {
  switch (category) {
    case "kem":
      return "kem";
    case "key-exchange":
      return "key-agree";
    case "signature":
      return "signature";
    case "hash":
      return "hash";
    default:
      // `certificate` / `tls` no longer route here (they become their own
      // assetType — see {@link classifyAsset}); `dependency` / `rng` and any
      // future category fall back to the valid "other" primitive.
      return "other";
  }
}

/** The CycloneDX 1.6 `cryptoProperties.assetType` a finding maps to. */
type CbomAssetType = "algorithm" | "certificate" | "protocol" | "related-crypto-material";

/**
 * Classify a finding into its CycloneDX 1.6 asset type. Most findings are
 * algorithm USAGE (`kem` / `key-exchange` / `signature` / `hash` / …). The
 * `certificate` category is a mix of real X.509 certificates and raw key
 * material, disambiguated by rule id; `tls` findings are protocol configuration.
 *
 * `discriminator` keeps distinct kinds in separate components (it is the algorithm
 * primitive for `algorithm`, the material type for `related-crypto-material`, the
 * protocol type for `protocol`, and empty for `certificate`).
 */
function classifyAsset(f: Finding): {
  assetType: CbomAssetType;
  discriminator: string;
  materialType?: string;
  protocolType?: string;
} {
  if (f.category === "tls") {
    return { assetType: "protocol", discriminator: "tls", protocolType: "tls" };
  }
  if (f.category === "certificate") {
    const id = f.ruleId.toLowerCase();
    // Route the explicitly key-SHAPED material to related-crypto-material…
    if (id.includes("private-key") || id.includes("keystore")) {
      return {
        assetType: "related-crypto-material",
        discriminator: "private-key",
        materialType: "private-key",
      };
    }
    if (id.includes("public-key")) {
      return {
        assetType: "related-crypto-material",
        discriminator: "public-key",
        materialType: "public-key",
      };
    }
    if (id.includes("message")) {
      return {
        assetType: "related-crypto-material",
        discriminator: "ciphertext",
        materialType: "ciphertext",
      };
    }
    // …and DEFAULT the rest of the `certificate` category to assetType
    // "certificate" — the category's own meaning. This covers real X.509 certs
    // and CSRs (pem-certificate/pem-cert-request) plus PKI trust material whose
    // ids don't spell "cert": ACM certs (cfn-acm-*), Vault PKI (vault-pki-*),
    // mesh identity, and SPIFFE X.509-SVIDs (spire-*). Previously these fell
    // through to related-crypto-material "key", mislabelling certificates.
    return { assetType: "certificate", discriminator: "" };
  }
  return { assetType: "algorithm", discriminator: primitiveFor(f.category) };
}

/** Select only a primitive justified by the inventoried name. */
function inventoryPrimitive(asset: InventoryAsset): string {
  switch (asset.kind) {
    case "key-agreement":
      return "key-agree";
    case "symmetric":
      if (/^(?:AES(?:-\d+)?|3DES)$/i.test(asset.algorithm)) return "block-cipher";
      if (/^(?:ChaCha20|RC4)$/i.test(asset.algorithm)) return "stream-cipher";
      return "other";
    default:
      return asset.kind;
  }
}

/**
 * Approximate CLASSICAL security strength (bits) of the common parameterisation
 * of a classical family — RSA-2048 / DH-2048 ≈ 112-bit, 256-bit curves ≈ 128-bit,
 * X448 ≈ 224-bit. (The QUANTUM level is 0 for all of these: Shor breaks them.)
 * 0 when the family is unknown. Reported so a CBOM doesn't imply these primitives
 * have zero classical strength today.
 */
function classicalSecurityLevelFor(algorithm: string): number {
  switch (algorithm) {
    case "RSA":
    case "DH":
    case "DSA":
      return 112;
    case "ECDH":
    case "ECDSA":
    case "EdDSA":
    case "X25519":
    case "ECIES":
      return 128;
    case "X448":
      return 224;
    default:
      return 0;
  }
}

/** Deterministic bom-ref for a (algorithm, primitive) asset key. */
function bomRef(key: string): string {
  return `crypto:${createHash("sha256").update(key, "utf8").digest("hex").slice(0, 16)}`;
}

interface Group {
  assetType: CbomAssetType;
  algorithm: string;
  discriminator: string;
  materialType?: string;
  protocolType?: string;
  findings: Finding[];
  observed?: InventoryAsset;
}

function locationOf({ file, line }: SourceLocation): string {
  return `${file}:${line}`;
}

/** Finding groups carry richer type information than their inventory rollups. */
function groupAssets(result: ScanResult<number | null>): Map<string, Group> {
  const groups = new Map<string, Group>();
  const covered = new Map<string, { count: number; sites: Set<string> }>();
  for (const f of result.findings) {
    const algorithm = f.algorithm ?? "unknown";
    const cls = classifyAsset(f);
    const key = `${cls.assetType}|${algorithm}|${cls.discriminator}`;
    const group = groups.get(key) ?? { ...cls, algorithm, findings: [] as Finding[] };
    group.findings.push(f);
    groups.set(key, group);
    const seen = covered.get(algorithm) ?? { count: 0, sites: new Set<string>() };
    seen.count++;
    seen.sites.add(locationOf(f.location));
    covered.set(algorithm, seen);
  }

  for (const asset of result.inventory.assets ?? []) {
    const { algorithm } = asset;
    // The inventory also includes findings that a caller may have baselined
    // since scanning. Retain evidence absent from the visible finding set.
    const seen = asset.posture === "quantum-vulnerable" ? covered.get(algorithm) : undefined;
    const locations = seen
      ? asset.locations.filter((loc) => !seen.sites.has(locationOf(loc)))
      : asset.locations;
    const count = Math.max(asset.count - (seen?.count ?? 0), locations.length);
    if (!count) continue;
    const discriminator = inventoryPrimitive(asset);
    const key = asset.parameterSet
      ? JSON.stringify(["algorithm", algorithm, discriminator, asset.parameterSet])
      : `algorithm|${algorithm}|${discriminator}`;
    const group: Group = groups.get(key) ?? {
      assetType: "algorithm",
      algorithm,
      discriminator,
      findings: [],
    };
    const prior = group.observed;
    group.observed = {
      ...asset,
      count: count + (prior?.count ?? 0),
      locations: [...(prior?.locations ?? []), ...locations],
    };
    groups.set(key, group);
  }
  return groups;
}

export const COUNT_PROP = "quantakrypto:occurrenceCount";

/** Family names already containing a parameter (AES-256, named groups) stay unchanged. */
function componentAlgorithm({ algorithm, observed }: Group): string {
  const parameter = observed?.parameterSet;
  if (!parameter || algorithm.endsWith("-" + parameter) || algorithm === parameter + " (hybrid)")
    return algorithm;
  if (algorithm === "SHA-2 (384/512)") return `SHA-${parameter}`;
  const suffix = " (pre-standard)";
  if (algorithm.endsWith(suffix))
    return `${algorithm.slice(0, -suffix.length)}-${parameter}${suffix}`;
  return `${algorithm}-${parameter}`;
}

/** Build a CycloneDX 1.6 CBOM with stable component IDs and source-free evidence. */
export function toCbom(result: ScanResult<number | null>): CycloneDxBom {
  const groups = groupAssets(result);
  const components: CbomComponent[] = [...groups.entries()]
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
    .map(([key, g]) => {
      const sites = new Map<string, string>();
      for (const { location, cwe } of g.findings) {
        const site = locationOf(location);
        const code = cwe && /^CWE-\d+$/.test(cwe) ? cwe : "";
        if (!sites.has(site) || code > sites.get(site)!) sites.set(site, code);
      }
      for (const loc of g.observed?.locations ?? []) {
        const site = locationOf(loc);
        if (!sites.has(site)) sites.set(site, "");
      }
      const occurrences = [...sites.keys()].sort().map((location) => ({
        location,
        ...(sites.get(location) ? { additionalContext: sites.get(location) } : {}),
      }));
      const posture = g.findings.length ? "quantum-vulnerable" : g.observed!.posture;
      const count = g.findings.length + (g.observed?.count ?? 0);
      const anyHndl = g.findings.some((f) => f.hndl);

      // The type-specific CycloneDX properties block + a human label for the name.
      let typeProps: Record<string, unknown>;
      let label: string;
      switch (g.assetType) {
        case "certificate":
          // A certificate / CSR: we know the public-key family but not the X.509
          // fields (subject, validity, refs) from a lexical scan, so the block is
          // left minimal — all certificateProperties are optional in 1.6.
          typeProps = { certificateProperties: {} };
          label = "certificate";
          break;
        case "related-crypto-material":
          typeProps = {
            relatedCryptoMaterialProperties: { type: g.materialType ?? "key" },
          };
          label = g.materialType ?? "key";
          break;
        case "protocol":
          typeProps = { protocolProperties: { type: g.protocolType ?? "tls" } };
          label = g.protocolType ?? "tls";
          break;
        case "algorithm":
        default:
          typeProps = {
            algorithmProperties: {
              primitive: g.discriminator,
              ...(g.observed?.parameterSet
                ? { parameterSetIdentifier: g.observed.parameterSet }
                : {}),
              // Inventory mentions alone cannot establish execution environment,
              // security strength or the operations the application performed.
              ...(g.findings.length
                ? {
                    executionEnvironment: "software-plain-ram",
                    classicalSecurityLevel: classicalSecurityLevelFor(g.algorithm),
                    nistQuantumSecurityLevel: 0,
                    cryptoFunctions:
                      g.discriminator === "signature"
                        ? ["sign", "verify"]
                        : g.discriminator === "kem"
                          ? ["encapsulate", "decapsulate"]
                          : ["other"],
                  }
                : {}),
            },
          };
          label = g.discriminator;
          break;
      }

      return {
        type: "cryptographic-asset" as const,
        "bom-ref": bomRef(key),
        name: `${componentAlgorithm(g)} (${label})`,
        cryptoProperties: {
          assetType: g.assetType,
          ...typeProps,
        },
        // The quantum posture flags are carried as CycloneDX component `properties`
        // (an open name/value list) rather than inside `cryptoProperties`, whose
        // 1.6 schema is `additionalProperties: false` — so a strict validator
        // accepts the BOM. Namespaced to avoid clashing with other tools' keys.
        properties: [
          {
            name: "quantakrypto:quantumVulnerable",
            value: String(posture === "quantum-vulnerable"),
          },
          { name: "quantakrypto:posture", value: posture },
          { name: COUNT_PROP, value: String(count) },
          { name: "quantakrypto:harvestNowDecryptLater", value: String(anyHndl) },
        ],
        evidence: { occurrences },
      };
    });

  const findingIds = result.findings
    .map((f) =>
      JSON.stringify([f.ruleId, f.location.file, f.location.line, f.location.column ?? 0]),
    )
    .sort();
  const serial = cbomSerial([result.root, result.toolVersion || VERSION, components, findingIds]);

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: serial,
    version: 1,
    metadata: {
      timestamp: result.finishedAt,
      tools: {
        components: [
          {
            type: "application",
            name: "qScan",
            version: result.toolVersion || VERSION,
          },
        ],
      },
      component: {
        type: "application",
        "bom-ref": "root",
        name: result.root,
      },
    },
    components,
  };
}

/** Stable across timestamps, sensitive to asset, count and evidence changes. */
export function cbomSerial(content: unknown): string {
  const h = createHash("sha256").update(JSON.stringify(content), "utf8").digest("hex");
  return `urn:uuid:${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-8${h.slice(17, 20)}-${h.slice(20, 32)}`;
}
