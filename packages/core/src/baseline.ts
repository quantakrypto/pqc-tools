/**
 * Canonical baseline shared by qScan and the GitHub Action. Each accepted
 * occurrence suppresses exactly one finding with the same identity.
 */
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

import type { Finding } from "./types.js";

/** Current on-disk baseline schema version. */
export const BASELINE_VERSION = 2 as const;

/** Versioned accepted fingerprints with optional occurrence counts. */
export interface Baseline {
  version: number;
  /** Sorted unique identities. Each accepts one occurrence by default. */
  fingerprints: string[];
  /** V2 stores the total accepted count for identities that occur more than once. */
  counts?: Record<string, number>;
}

/**
 * Source fingerprints survive line shifts, reformatting and v1 migration.
 * Advisories have no source snippet, so v1 gave every advisory in a
 * manifest the same identity. Give them a separate namespace keyed by package
 * and advisory ID. An old manifest-wide waiver then matches nothing.
 */
export function fingerprintFinding(f: Finding): string {
  const input =
    f.ruleId === "dep-advisory"
      ? JSON.stringify([
          f.ruleId,
          f.location.file,
          f.advisory?.package ?? f.message,
          f.advisory?.id ?? f.title,
        ])
      : `${f.ruleId}|${f.location.file}|${(f.location.snippet ?? "").replace(/\s+/g, " ").trim()}`;
  return createHash("sha256").update(input, "utf8").digest("hex");
}

/** Build a deterministic baseline without losing repeated occurrences. */
export function baselineFromFindings(findings: readonly Finding[]): Baseline {
  const totals = new Map<string, number>();
  for (const f of findings) {
    const key = fingerprintFinding(f);
    totals.set(key, (totals.get(key) ?? 0) + 1);
  }
  const fingerprints = [...totals.keys()].sort();
  const counts: Record<string, number> = {};
  for (const key of fingerprints) {
    const count = totals.get(key)!;
    if (count > 1) counts[key] = count;
  }
  return {
    version: BASELINE_VERSION,
    fingerprints,
    ...(Object.keys(counts).length ? { counts } : {}),
  };
}

/**
 * Consume each occurrence once, preserving input order in each partition.
 * V1 stored no counts, so it can only establish one acceptance per identity.
 */
export function applyBaseline(
  findings: readonly Finding[],
  baseline: Baseline,
): { newFindings: Finding[]; suppressed: Finding[] } {
  const remaining = new Map<string, number>();
  for (const key of baseline.fingerprints) {
    if (baseline.version === 1) remaining.set(key, 1);
    if (baseline.version === BASELINE_VERSION) {
      const count = baseline.counts?.[key] ?? 1;
      if (Number.isSafeInteger(count) && count > 0) remaining.set(key, count);
    }
  }
  const newFindings: Finding[] = [];
  const suppressed: Finding[] = [];
  for (const f of findings) {
    const key = fingerprintFinding(f);
    const left = remaining.get(key) ?? 0;
    if (left > 0) {
      remaining.set(key, left - 1);
      suppressed.push(f);
    } else newFindings.push(f);
  }
  return { newFindings, suppressed };
}

function parseBaseline(text: string, path: string): Baseline {
  const label = `baseline file "${path}"`;
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error(`${label} is not valid JSON`);
  }
  const obj = parsed as Partial<Baseline> | null;
  if (!Array.isArray(obj?.fingerprints) || !obj.fingerprints.every((x) => typeof x === "string")) {
    throw new Error(`${label} is missing a string "fingerprints" array`);
  }
  const { version = 1, fingerprints, counts } = obj;
  if (version !== 1 && version !== BASELINE_VERSION) {
    throw new Error(`${label} has an unsupported version`);
  }
  if (counts === undefined) return { version, fingerprints };
  const keys = new Set(fingerprints);
  if (
    version !== BASELINE_VERSION ||
    !counts ||
    typeof counts !== "object" ||
    Array.isArray(counts) ||
    Object.entries(counts).some(([key, n]) => !keys.has(key) || !Number.isSafeInteger(n) || n < 1)
  ) {
    throw new Error(`${label} has invalid occurrence counts`);
  }
  return { version, fingerprints, counts };
}

/**
 * Missing or malformed files suppress nothing by default.
 * Strict mode reports errors for an explicitly requested baseline.
 */
export async function loadBaseline(
  path: string,
  options: { strict?: boolean } = {},
): Promise<Baseline> {
  const empty: Baseline = { version: BASELINE_VERSION, fingerprints: [] };
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (cause) {
    if (options.strict) {
      const detail = cause instanceof Error ? cause.message : String(cause);
      throw new Error(`could not read baseline file "${path}": ${detail}`, { cause });
    }
    return empty;
  }
  try {
    return parseBaseline(text, path);
  } catch (cause) {
    if (options.strict) throw cause;
    return empty;
  }
}

/** Write a baseline derived from the given findings as pretty JSON. */
export async function saveBaseline(path: string, findings: readonly Finding[]): Promise<Baseline> {
  const baseline = baselineFromFindings(findings);
  await writeFile(path, `${JSON.stringify(baseline, null, 2)}\n`, "utf8");
  return baseline;
}
