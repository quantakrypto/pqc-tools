/** Opt-in transport for qscan dependencies. All package names require explicit CLI consent. */
import { createHash } from "node:crypto";
import { parseBoundedJson } from "@quantakrypto/core";
import type {
  DependencyCryptoAsset,
  DependencyCryptoRecord,
  DependencyInventory,
} from "@quantakrypto/core";

const ENDPOINT = "https://opencbom.com/api/v1/lookup";
const MAX_RESPONSE = 2_097_152;
const attribution = {
  provider: "OpenCBOM",
  url: "https://opencbom.com/",
  endpoint: ENDPOINT,
  license: "CC BY 4.0",
  licenseUrl: "https://creativecommons.org/licenses/by/4.0/",
  changes: "Exact release matches only. Algorithm names and coverage summarised by qScan.",
};

function object(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function label(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= 256 && !/\p{Cc}/u.test(v);
}

async function readResponse(response: Response): Promise<Buffer> {
  if (
    !response.ok ||
    response.redirected ||
    !response.body ||
    Number(response.headers.get("content-length")) > MAX_RESPONSE
  ) {
    await response.body?.cancel();
    throw new Error("invalid OpenCBOM response");
  }
  const chunks: Uint8Array[] = [];
  let length = 0;
  // Count decoded bytes too, including compressed and chunked responses.
  for await (const chunk of response.body) {
    length += chunk.byteLength;
    if (length > MAX_RESPONSE) throw new Error("OpenCBOM response too large");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks, length);
}

const statuses = new Set([
  "evidence-found",
  "none-found",
  "not-analysed",
  "scan-failed",
  "not-scanned",
  "lookup-failed",
  "not-supported",
  "no-public-source",
]);

/** The API may return a different release in a successful response. */
function project(item: DependencyCryptoRecord, row: unknown): DependencyCryptoRecord {
  if (
    !object(row) ||
    row.purl !== item.purl ||
    typeof row.found !== "boolean" ||
    !label(row.analysis) ||
    !statuses.has(row.analysis)
  )
    throw new Error("malformed OpenCBOM result");
  const version = item.purl.slice(item.purl.lastIndexOf("@") + 1);
  const unknown: DependencyCryptoRecord = {
    ...item,
    evidence: { kind: "opencbom" },
    reason: row.analysis,
  };
  if (!row.found) {
    if (row.analysis === "evidence-found") throw new Error("inconsistent OpenCBOM result");
    return unknown;
  }
  if (row.analysis === "lookup-failed") return unknown;
  if (typeof row.exactVersion !== "boolean" || !label(row.version) || !label(row.scannedVersion))
    throw new Error("incomplete OpenCBOM version identity");
  if (
    row.exactVersion !== true ||
    row.version !== version ||
    row.scannedVersion !== version ||
    (row.versionMatch !== undefined && row.versionMatch !== "exact")
  ) {
    return { ...unknown, reason: "version-mismatch" };
  }
  unknown.evidence = {
    kind: "opencbom",
    scannedVersion: version,
    ...(label(row.scannedAt) ? { scannedAt: row.scannedAt } : {}),
    ...(label(row.scanner) ? { scanner: row.scanner } : {}),
    ...(label(row.analysisCoverage) ? { analysisCoverage: row.analysisCoverage } : {}),
  };
  if (row.analysis !== "evidence-found") return unknown;
  if (row.detection !== undefined && row.detection !== "crypto_detected")
    throw new Error("inconsistent OpenCBOM detection");
  const assets: DependencyCryptoAsset[] = [];
  for (const [field, posture] of [
    ["quantumVulnerable", "quantum-vulnerable"],
    ["postQuantum", "post-quantum"],
  ]) {
    const names = row[field];
    if (!Array.isArray(names) || names.length > 512 || !names.every(label))
      throw new Error("invalid OpenCBOM algorithm list");
    for (const name of new Set(names)) assets.push({ type: "algorithm", name, posture });
  }
  // The lookup reports only these two classes, even when other assets exist.
  if (!assets.length) return { ...unknown, reason: "no-classified-algorithms" };
  delete unknown.reason;
  return { ...unknown, status: "detected", assets };
}

export async function lookupOpenCbom(
  inventory: DependencyInventory,
  approved: readonly string[],
  request: typeof fetch = fetch,
) {
  const items = new Map(inventory.packages.map((p) => [p.purl, p]));
  const purls = [...new Set(approved)].sort();
  if (!purls.length || purls.length > 100) throw new Error("approve 1 to 100 unique public PURLs");
  for (const purl of purls) {
    const item = items.get(purl);
    if (!item?.lookupEligible || item.evidence)
      throw new Error(
        "--opencbom requires an eligible public inventory PURL without local evidence",
      );
  }
  const summary = { ...attribution, requested: purls.length };
  const merged = (results: Map<string, DependencyCryptoRecord>) =>
    inventory.packages.map((p) => results.get(p.purl) ?? p);
  try {
    const response = await request(ENDPOINT, {
      method: "POST",
      redirect: "error",
      credentials: "omit",
      signal: AbortSignal.timeout(5000),
      headers: { "content-type": "application/json", accept: "application/json" },
      body: JSON.stringify({ purls }),
    });
    const bytes = await readResponse(response);
    const data = parseBoundedJson(bytes, MAX_RESPONSE);
    if (
      !object(data) ||
      !Array.isArray(data.results) ||
      data.results.length !== purls.length ||
      (data.count !== undefined && data.count !== purls.length) ||
      data.truncated
    )
      throw new Error("incomplete OpenCBOM response");
    // Reject reordered, repeated and unrequested identities as a single batch.
    const results = new Map<string, DependencyCryptoRecord>();
    for (const [i, purl] of purls.entries())
      results.set(purl, project(items.get(purl)!, data.results[i]));
    const complete = ![...results.values()].some((p) => p.reason === "lookup-failed");
    return {
      ...inventory,
      packages: merged(results),
      lookup: { ...summary, complete, sha256: createHash("sha256").update(bytes).digest("hex") },
    };
  } catch {
    const failures = new Map<string, DependencyCryptoRecord>();
    for (const purl of purls)
      failures.set(purl, {
        ...items.get(purl)!,
        reason: "lookup-failed",
        evidence: { kind: "opencbom" },
      });
    return { ...inventory, packages: merged(failures), lookup: { ...summary, complete: false } };
  }
}
