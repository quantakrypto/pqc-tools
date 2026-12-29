/**
 * Offline, unsigned qScan bridge. Matches quantakrypto/crypto-agility at
 * 00341b6, schema/crypto-agility-v2.schema.json and tools/qscan.py.
 */
import { createHash } from "node:crypto";
import { parseBoundedJson } from "./bounded-json.js";
import { validateCryptoAgilityManifest } from "./crypto-agility.js";
import type { CryptoAgilityManifest, ManifestValidation } from "./crypto-agility.js";
import { SEVERITY_ORDER } from "./severity.js";

type Reader<T> = (value: unknown, path: string) => T;
type Fields = Record<string, Reader<unknown>>;
type Values<T extends Fields> = { [K in keyof T]: ReturnType<T[K]> };

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// Read a closed object. The field declarations also define the public types.
function shape<R extends Fields, O extends Fields = Record<never, never>>(
  required: R,
  optional?: O,
): Reader<Values<R> & Partial<Values<O>>> {
  return (value, path) => {
    if (!record(value)) throw new Error(`${path} must be an object`);
    const fields: Fields = { ...required, ...optional };
    for (const key of Object.keys(value)) {
      if (!Object.hasOwn(fields, key)) throw new Error(`unexpected field in ${path}`);
    }
    const result: Record<string, unknown> = {};
    for (const [key, read] of Object.entries(fields)) {
      if (Object.hasOwn(value, key)) result[key] = read(value[key], path + "." + key);
      else if (Object.hasOwn(required, key)) throw new Error(`missing ${path}.${key}`);
    }
    return result as Values<R> & Partial<Values<O>>;
  };
}

function choices<const T extends string | number>(...values: T[]): Reader<T> {
  return (value, path) => {
    if (!values.includes(value as T))
      throw new Error(`${path} must be one of ${values.join(", ")}`);
    return value as T;
  };
}

function list<T>(read: Reader<T>, min = 0, max = 256): Reader<T[]> {
  return (value, path) => {
    if (!Array.isArray(value) || value.length < min || value.length > max)
      throw new Error(`${path} must have ${min} to ${max} entries`);
    return Array.from(value, (item, i) => read(item, `${path}[${i}]`));
  };
}

const text: Reader<string> = (value, path) => {
  if (
    typeof value !== "string" ||
    !value ||
    [...value].length > 2048 ||
    /[\ud800-\udfff]/u.test(value)
  )
    throw new Error(`${path} must be a string of 1 to 2048 characters`);
  return value;
};

const unique: Reader<string[]> = (value, path) => {
  const strings = list(text)(value, path);
  if (new Set(strings).size !== strings.length) throw new Error(`duplicate entry in ${path}`);
  return strings;
};

function checkUri(value: string, path: string): string {
  if (
    !/^[a-z][a-z0-9+.-]*:/i.test(value) ||
    /[^\x21-\x7e]|[<>"{}|\\^\x60]|%(?![0-9a-f]{2})/i.test(value)
  )
    throw new Error(`invalid URI at ${path}`);
  new URL(value);
  return value;
}

// Normalise to six fractional digits for lossless, chronological comparison.
// Date.parse alone silently rolls over 24:00 and invalid calendar dates.
function utc(value: string): string {
  return value.slice(0, 19) + "." + value.slice(20, -1).padEnd(6, "0") + "Z";
}

const timestamp: Reader<string> = (value, path) => {
  if (
    typeof value !== "string" ||
    !/^(?!0000)\d{4}-\d\d-\d\dT\d\d:\d\d:[0-5]\d(?:\.\d{1,6})?Z$/.test(value) ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(value).toISOString().slice(0, 19) !== value.slice(0, 19)
  )
    throw new Error(`${path} requires a UTC RFC3339 timestamp`);
  return value;
};

const readProfiles = list(
  shape(
    {
      id: text,
      endpointRole: choices("client", "server", "peer", "gateway"),
      deviceClass: choices(
        "browser",
        "mobile",
        "desktop",
        "server",
        "iot",
        "embedded",
        "industrial",
        "network",
        "other",
      ),
      protocol: text,
      keyEstablishment: unique,
      authentication: unique,
      fallback: choices("deny-classical", "allow-classical", "unknown"),
    },
    { constraints: list(text), evidenceIds: unique },
  ),
  1,
  64,
);

const readDocument = shape(
  {
    version: choices(2),
    manifestType: choices("crypto-agility"),
    generatedAt: timestamp,
    expiresAt: timestamp,
    subject: shape(
      { kind: choices("origin", "service", "repository", "artifact", "device-fleet"), id: text },
      { environment: text, commit: text },
    ),
    profiles: readProfiles,
    observations: list(
      shape(
        {
          id: text,
          capability: text,
          value: choices("supported", "unsupported", "unknown"),
          method: choices("observed", "inferred", "declared"),
          observedAt: timestamp,
        },
        { evidenceIds: unique },
      ),
    ),
    migration: list(
      shape(
        {
          id: text,
          usage: choices("key-establishment", "authentication", "signature", "encryption", "other"),
          status: choices("unknown", "planned", "blocked", "in-progress", "validated", "deployed"),
        },
        {
          algorithm: text,
          target: text,
          deadline: timestamp,
          profileIds: unique,
          evidenceIds: unique,
          blockers: list(text),
        },
      ),
    ),
  },
  {
    evidence: list(
      shape(
        {
          id: text,
          mediaType: text,
          subjectId: text,
          digest: shape({ algorithm: choices("sha-256", "sha-384", "sha-512"), value: text }),
        },
        { uri: (v: unknown, p: string) => checkUri(text(v, p), p) },
      ),
    ),
    policies: list(shape({ id: text, scope: text, source: text }, { effectiveAt: timestamp })),
    exceptions: list(
      shape({ findingId: text, reason: text, expiresAt: timestamp }, { owner: text }),
    ),
  },
);

/** Native crypto-agility v2 schema. */
export type CryptoAgilityManifestV2 = ReturnType<typeof readDocument>;
export type CryptoAgilityProfileV2 = CryptoAgilityManifestV2["profiles"][number];

/** Schema and cross-reference checks are independent of the wall clock. */
function checked(value: unknown): CryptoAgilityManifestV2 {
  const m = readDocument(value, "manifest");
  if (utc(m.expiresAt) <= utc(m.generatedAt))
    throw new Error("expiry must follow source generation");
  const { observations, profiles, migration, evidence = [], policies = [] } = m;
  for (const group of [observations, profiles, migration, evidence, policies]) {
    if (new Set(group.map((x) => x.id)).size !== group.length)
      throw new Error("duplicate ID in manifest collection");
  }
  for (const item of evidence) {
    if (item.subjectId !== m.subject.id) throw new Error("evidence subject mismatch");
    const { algorithm, value } = item.digest;
    const lengths = { "sha-256": 64, "sha-384": 96, "sha-512": 128 };
    if (!/^[0-9a-f]+$/.test(value) || value.length !== lengths[algorithm])
      throw new Error("invalid evidence digest");
  }
  const available = new Set(evidence.map((e) => e.id));
  for (const item of [...observations, ...migration, ...profiles]) {
    if (item.evidenceIds?.some((id) => !available.has(id)))
      throw new Error("missing referenced evidence");
  }
  const knownProfiles = new Set(profiles.map((p) => p.id));
  for (const item of migration) {
    if (item.profileIds?.some((id) => !knownProfiles.has(id)))
      throw new Error("missing referenced profile");
  }
  return m;
}

function validation(check: () => void): ManifestValidation {
  try {
    check();
    return { valid: true, errors: [] };
  } catch (e) {
    return { valid: false, errors: [e instanceof Error ? e.message : String(e)] };
  }
}

/** Validate a generic v2 document locally, without trust or freshness claims. */
export function validateCryptoAgilityManifestV2(value: unknown): ManifestValidation {
  return validation(() => checked(value));
}

export interface CryptoAgilityBinding {
  repository: string;
  commit: string;
}
export interface CryptoAgilityV2Options extends CryptoAgilityBinding {
  /** A JSON array of explicit operator profiles, validated before use. */
  profiles: unknown;
  expiresAt: string;
}

function checkConformance(value: unknown): void {
  if (value === undefined) return;
  if (
    !record(value) ||
    typeof value.policy !== "string" ||
    !value.policy ||
    !["conformant", "conditional", "nonconformant"].some((s) => s === value.status) ||
    (value.statement !== undefined && typeof value.statement !== "string") ||
    (value.exceptions !== undefined &&
      (!Array.isArray(value.exceptions) ||
        value.exceptions.some(
          (e: unknown) =>
            !record(e) ||
            typeof e.family !== "string" ||
            !e.family ||
            typeof e.justification !== "string" ||
            !e.justification ||
            (e.acceptedUntil != null && !Number.isInteger(e.acceptedUntil)),
        )))
  )
    throw new Error("invalid qScan v1 conformance");
}

function sourceFrom(raw: Uint8Array, binding: CryptoAgilityBinding): CryptoAgilityManifest {
  const value = parseBoundedJson(raw);
  const validation = validateCryptoAgilityManifest(value);
  if (!validation.valid) throw new Error("invalid qScan v1 source: " + validation.errors[0]);
  const source = value as CryptoAgilityManifest;
  const { generator, subject, posture, cbomSummary, policy } = source;
  if (generator.name !== "qScan") throw new Error("qScan generator required");
  if (
    !binding.repository ||
    !binding.commit ||
    subject.repository !== binding.repository ||
    subject.commit !== binding.commit
  )
    throw new Error("qScan repository/commit binding mismatch or absent");
  // The interoperable v1 schema has stricter constraints than the legacy
  // local shape check. Keep old CLI behaviour outside this bridge.
  const q = posture.quantumVulnerable;
  const counts = [
    q.total,
    ...SEVERITY_ORDER.map((k) => q.bySeverity[k]),
    posture.hndlExposedCount,
    cbomSummary.assetCount,
    ...cbomSummary.algorithmFamilies.map((f) => f.count),
  ];
  if (
    counts.some((n) => !Number.isSafeInteger(n) || n < 0) ||
    !Number.isInteger(policy.deprecateClassicalAfter) ||
    !Number.isInteger(policy.disallowClassicalAfter) ||
    !policy.source ||
    !policy.citation ||
    !generator.version ||
    !subject.root ||
    !cbomSummary.serialNumber ||
    cbomSummary.algorithmFamilies.some((f) => !f.family)
  )
    throw new Error("invalid qScan v1 metadata or count");
  if (source.attestation) checkUri(source.attestation.url, "attestation.url");
  if (record(value)) checkConformance(value.conformance);
  return source;
}

// Python sorts by Unicode scalar value. UTF-8 preserves that order.
function compare(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a), Buffer.from(b));
}

/**
 * Convert exact qScan v1 bytes to a v2 document. No runtime observations,
 * implicit profiles or attestations are manufactured from a source scan.
 */
export function buildCryptoAgilityManifestV2(
  raw: Uint8Array,
  options: CryptoAgilityV2Options,
): CryptoAgilityManifestV2 {
  const source = sourceFrom(raw, options);
  const profiles = readProfiles(options.profiles, "profiles");
  if (profiles.some((p) => p.evidenceIds?.length))
    throw new Error("qScan profiles cannot claim runtime evidence");
  const families = source.cbomSummary.algorithmFamilies;
  if (new Set(families.map((f) => f.family)).size !== families.length)
    throw new Error("duplicate algorithm family");
  const evidenceId = "qscan-source";
  const base = { observedAt: source.generatedAt, evidenceIds: [evidenceId] };
  const observations: CryptoAgilityManifestV2["observations"] = [];
  families
    .sort((a, b) => compare(a.family, b.family))
    .forEach(({ family, count }, i) => {
      if (count > 0)
        observations.push({
          ...base,
          id: "qscan-family-" + i,
          capability: "source-uses:" + family,
          value: "supported",
          method: "inferred",
        });
    });
  const hybrid = source.posture.hybridKexInUse;
  observations.push({
    ...base,
    id: "qscan-hybrid-declaration",
    capability: "hybrid-key-establishment",
    value: hybrid === null ? "unknown" : hybrid ? "supported" : "unsupported",
    method: "declared",
  });
  const manifest = checked({
    version: 2,
    manifestType: "crypto-agility",
    generatedAt: source.generatedAt,
    expiresAt: options.expiresAt,
    subject: { kind: "repository", id: options.repository, commit: options.commit },
    observations,
    profiles: profiles.sort((a, b) => compare(a.id, b.id)),
    migration: [],
    evidence: [
      {
        id: evidenceId,
        subjectId: options.repository,
        mediaType: "application/json",
        uri: "file:qscan-v1.json",
        digest: { algorithm: "sha-256", value: createHash("sha256").update(raw).digest("hex") },
      },
    ],
  });
  if (Buffer.byteLength(encodeCryptoAgilityManifestV2(manifest)) > 1_048_576)
    throw new Error("v2 manifest exceeds 1 MiB");
  return manifest;
}

/** Match the reference adapter's sorted compact JSON and final line feed. */
export function encodeCryptoAgilityManifestV2(manifest: CryptoAgilityManifestV2): string {
  return (
    JSON.stringify(manifest, (_key, value: unknown) =>
      record(value)
        ? Object.fromEntries(
            Object.keys(value)
              .sort()
              .map((key) => [key, value[key]]),
          )
        : value,
    ) + "\n"
  );
}

/**
 * Check freshness and reproduce the document from exact local source bytes.
 * A caller can pin expected declarations independently. The digest alone
 * establishes neither the operator's identity nor the truth of the claims.
 */
export function verifyCryptoAgilityManifestV2(
  value: unknown,
  raw: Uint8Array,
  options: CryptoAgilityBinding & {
    now?: Date;
    profiles?: unknown;
    expiresAt?: string;
  },
): ManifestValidation {
  return validation(() => {
    const manifest = checked(value);
    const now = options.now ?? new Date();
    if (utc(manifest.expiresAt) <= utc(now.toISOString())) throw new Error("manifest expired");
    if (utc(manifest.generatedAt) > utc(new Date(now.getTime() + 300_000).toISOString()))
      throw new Error("manifest generation is in the future");
    const expected = buildCryptoAgilityManifestV2(raw, {
      ...options,
      profiles: options.profiles === undefined ? manifest.profiles : options.profiles,
      expiresAt: options.expiresAt ?? manifest.expiresAt,
    });
    if (encodeCryptoAgilityManifestV2(manifest) !== encodeCryptoAgilityManifestV2(expected))
      throw new Error("manifest does not match qScan source digest, identity or declarations");
  });
}
