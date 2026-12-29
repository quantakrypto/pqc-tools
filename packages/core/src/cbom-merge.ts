/**
 * Merge multiple CycloneDX 1.6 CBOMs into one combined cryptographic bill of
 * materials. This is what turns the "code + infra + live-endpoint" story into a
 * single artifact: a qScan CBOM (code + infrastructure-as-code/config) and a
 * qProbe CBOM (live endpoints) both emit `cryptographic-asset` components keyed by
 * a deterministic `bom-ref` per (algorithm, primitive), so merging is a union with
 * dedup — the same crypto seen by two planes collapses to one component whose
 * occurrence evidence spans both.
 *
 * Output is deterministic (components sorted by bom-ref, occurrences sorted by
 * location, a stable serial derived from the merged content), so re-merging the
 * same inputs yields byte-identical output.
 */
import { cbomSerial, COUNT_PROP } from "./cbom.js";
import type { CycloneDxBom, CbomComponent } from "./cbom.js";

/** Occurrence record shape inside a component's `evidence.occurrences`. */
interface Occurrence {
  location: string;
  line?: number;
  offset?: number;
  additionalContext?: string;
}

function occurrencesOf(c: CbomComponent): Occurrence[] {
  const ev = c.evidence as { occurrences?: unknown } | undefined;
  const occ = ev?.occurrences;
  if (!Array.isArray(occ)) return [];
  // External occurrence context may be arbitrary source text. Keep only
  // coordinates and the CWE identifier used by our own exporter.
  return (occ as Occurrence[]).map(({ location, line, offset, additionalContext }) => ({
    location,
    ...(line !== undefined ? { line } : {}),
    ...(offset !== undefined ? { offset } : {}),
    ...(additionalContext && /^CWE-\d+$/.test(additionalContext) ? { additionalContext } : {}),
  }));
}

const HNDL_PROP = "quantakrypto:harvestNowDecryptLater";

function hndlOf(c: CbomComponent): boolean {
  // The flag is carried as a CycloneDX component `property` (name/value). Fall back
  // to the legacy `cryptoProperties.harvestNowDecryptLater` location so an
  // externally-authored / older CBOM still merges correctly.
  const prop = c.properties?.find((p) => p.name === HNDL_PROP);
  if (prop) return prop.value === "true";
  return (
    (c.cryptoProperties as { harvestNowDecryptLater?: unknown } | undefined)
      ?.harvestNowDecryptLater === true
  );
}

function countOf(c: CbomComponent, fallback: number): number {
  const count = Number(c.properties?.find((p) => p.name === COUNT_PROP)?.value);
  return Number.isSafeInteger(count) && count >= fallback ? count : fallback;
}

/** Union + dedup occurrences by `location`, sorted deterministically. */
function mergeOccurrences(a: Occurrence[], b: Occurrence[]): Occurrence[] {
  const byLoc = new Map<string, Occurrence>();
  for (const o of [...a, ...b]) {
    const key = JSON.stringify([o.location, o.line, o.offset]);
    if (!byLoc.has(key)) byLoc.set(key, o);
  }
  return [...byLoc.values()].sort((x, y) =>
    x.location < y.location
      ? -1
      : x.location > y.location
        ? 1
        : (x.line ?? -1) - (y.line ?? -1) || (x.offset ?? -1) - (y.offset ?? -1),
  );
}

/**
 * Merge CBOMs into one. Components with the same `bom-ref` (same algorithm +
 * primitive) are combined; their occurrence evidence is unioned and their
 * harvest-now-decrypt-later flag is OR-ed. Tool and root metadata from every input
 * is preserved.
 */
export function mergeCboms(boms: readonly CycloneDxBom[]): CycloneDxBom {
  const byRef = new Map<string, CbomComponent>();
  const toolComponents: unknown[] = [];
  const toolSeen = new Set<string>();
  const roots: string[] = [];

  // Choose a consistent primary component even if the inputs are reversed.
  const ordered = [...boms].sort((a, b) =>
    (a.serialNumber ?? "").localeCompare(b.serialNumber ?? ""),
  );
  const contributors = new Set<string>();
  for (const bom of ordered) {
    // Collect tool + root metadata (dedup tools by name@version).
    const tools = (bom.metadata as { tools?: { components?: unknown[] } })?.tools?.components;
    if (Array.isArray(tools)) {
      for (const t of tools) {
        const tc = t as { name?: string; version?: string };
        const key = `${tc.name}@${tc.version}`;
        if (!toolSeen.has(key)) {
          toolSeen.add(key);
          toolComponents.push(t);
        }
      }
    }
    const root = (bom.metadata as { component?: { name?: string } })?.component?.name;
    if (typeof root === "string" && root && !roots.includes(root)) roots.push(root);

    // `components` is optional in the CycloneDX 1.6 spec — a legal CBOM can carry none
    // (a scan that found nothing). Treat a missing array as empty instead of crashing.
    for (const c of bom.components ?? []) {
      const ref = c["bom-ref"];
      const occurrences = mergeOccurrences([], occurrencesOf(c));
      const contributor = JSON.stringify([ref, root, c.properties, hndlOf(c), occurrences]);
      if (contributors.has(contributor)) continue;
      contributors.add(contributor);
      const existing = byRef.get(ref);
      if (!existing) {
        // Deep-ish copy so we can mutate evidence/properties without touching the input.
        byRef.set(ref, {
          ...c,
          cryptoProperties: { ...c.cryptoProperties },
          properties: c.properties ? [...c.properties] : undefined,
          evidence: { occurrences },
        });
      } else {
        const previous = occurrencesOf(existing);
        const merged = mergeOccurrences(previous, occurrences);
        // Inventories retain a small sample of locations. Sum independent
        // sources, discounting overlapping evidence and identical contributors.
        const overlap = previous.length + occurrences.length - merged.length;
        const priorCount = countOf(existing, previous.length);
        const nextCount = countOf(c, occurrences.length);
        const count =
          overlap > 0 ? Math.max(priorCount, nextCount, merged.length) : priorCount + nextCount;
        const hndl = hndlOf(existing) || hndlOf(c);
        existing.evidence = { occurrences: merged };
        existing.properties = [
          ...(existing.properties ?? []).filter(
            (p) => p.name !== HNDL_PROP && p.name !== COUNT_PROP,
          ),
          { name: COUNT_PROP, value: String(count) },
          { name: HNDL_PROP, value: String(hndl) },
        ];
      }
    }
  }

  const components = [...byRef.values()].sort((a, b) =>
    a["bom-ref"] < b["bom-ref"] ? -1 : a["bom-ref"] > b["bom-ref"] ? 1 : 0,
  );

  roots.sort();
  const serialNumber = cbomSerial([roots, components]);

  return {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber,
    version: 1,
    metadata: {
      tools: { components: toolComponents },
      component: {
        type: "application",
        "bom-ref": "root",
        name: roots.length ? `combined: ${roots.join(" + ")}` : "combined",
      },
    },
    components,
  };
}
