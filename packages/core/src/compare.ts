import { fingerprintFinding } from "./baseline.js";
import { SEVERITY_ORDER } from "./severity.js";
import type { Finding, InventoryAsset, ScanResult, Severity } from "./types.js";

/** Public comparison output never contains the source snippet or finding message. */
export interface FindingOccurrence {
  fingerprint: string;
  ruleId: string;
  file: string;
  line: number;
  column?: number;
  severity: Severity;
}

interface Delta {
  before: number;
  after: number;
  delta: number;
}

export interface AssetChange extends Delta {
  algorithm: string;
  parameterSet?: string;
  kind: InventoryAsset["kind"];
  posture: InventoryAsset["posture"];
}

export interface ScanComparison {
  /** False means the two sets of observations cannot establish introductions or resolutions. */
  comparable: boolean;
  warnings: string[];
  introduced: FindingOccurrence[];
  resolved: FindingOccurrence[];
  /** Matched occurrences, including those that changed severity, at their latest locations. */
  persisting: FindingOccurrence[];
  severityChanges: { before: FindingOccurrence; after: FindingOccurrence }[];
  /** Unmatched observations when the reports have incomplete or dissimilar scope. */
  onlyBefore: FindingOccurrence[];
  onlyAfter: FindingOccurrence[];
  score: Delta;
  hndl: Delta;
  bySeverity: Record<Severity, Delta>;
  assets: AssetChange[];
}

type Snapshot = ScanResult;
type Asset = InventoryAsset;

const nonempty = (s: unknown) => typeof s === "string" && s.trim().length > 0;
const count = (n: number) => Number.isSafeInteger(n) && n >= 0;
const digest = (s: unknown) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const delta = (before: number, after: number): Delta => ({ before, after, delta: after - before });

function occurrence(f: Finding & { fingerprint?: string }, side: string): FindingOccurrence {
  const loc = f?.location;
  if (
    !nonempty(f?.ruleId) ||
    !nonempty(loc?.file) ||
    !count(loc?.line) ||
    loc.line === 0 ||
    (loc.column !== undefined && (!count(loc.column) || loc.column === 0)) ||
    !SEVERITY_ORDER.includes(f.severity) ||
    (f.fingerprint !== undefined && !digest(f.fingerprint)) ||
    (loc.snippet !== undefined && typeof loc.snippet !== "string")
  ) {
    throw new TypeError(`Invalid finding in ${side} qScan report`);
  }
  // The reporter calculates this before redaction. Re-hashing the redacted
  // location would collapse different occurrences of the same rule in a file.
  return {
    fingerprint: f.fingerprint ?? fingerprintFinding(f),
    ruleId: f.ruleId,
    file: loc.file,
    line: loc.line,
    ...(loc.column !== undefined ? { column: loc.column } : {}),
    severity: f.severity,
  };
}

function readSnapshot(input: unknown, side: string, warnings: string[]) {
  const scan = input as Snapshot;
  const inventory = scan?.inventory;
  if (
    !nonempty(scan?.root) ||
    !nonempty(scan?.toolVersion) ||
    !count(scan?.filesScanned) ||
    !Array.isArray(scan?.findings) ||
    !count(inventory?.hndlCount) ||
    !Number.isFinite(inventory.readinessScore) ||
    inventory.readinessScore < 0 ||
    inventory.readinessScore > 100 ||
    (inventory.assets !== undefined && !Array.isArray(inventory.assets))
  ) {
    throw new TypeError(`Expected a qScan JSON report for ${side}`);
  }
  const { scope, diagnostics, coverage, analyzedFiles, filesScanned } = scan;
  if (
    !scope ||
    !digest(scope.settings) ||
    typeof scope.audit !== "boolean" ||
    typeof scope.baseline !== "boolean" ||
    typeof scope.auditIncomplete !== "boolean"
  ) {
    warnings.push(`${side} has unknown scan settings`);
  } else {
    if (scope.selection !== "full") warnings.push(`${side} used a file list`);
    if (scope.baseline) warnings.push(`${side} used a baseline`);
    if (scope.auditIncomplete) warnings.push(`${side} has incomplete audit checks`);
  }
  if (
    !filesScanned ||
    analyzedFiles === undefined ||
    (!analyzedFiles && coverage?.sourceEnabled !== false) ||
    !count(analyzedFiles) ||
    analyzedFiles > filesScanned ||
    !diagnostics ||
    diagnostics.unreadable !== 0 ||
    diagnostics.skippedMinified !== 0 ||
    (coverage !== undefined && coverage?.status !== "complete")
  ) {
    warnings.push(`${side} has partial, empty or unknown coverage`);
  }

  const findings = scan.findings.map((f) => occurrence(f, side));
  const counts = new Map<Severity, number>();
  for (const finding of findings)
    counts.set(finding.severity, (counts.get(finding.severity) ?? 0) + 1);
  if (
    !scope?.baseline &&
    (!inventory.bySeverity ||
      inventory.hndlCount > findings.length ||
      SEVERITY_ORDER.some(
        (severity) => (counts.get(severity) ?? 0) !== inventory.bySeverity[severity],
      ))
  ) {
    warnings.push(`${side} finding counts disagree with the inventory`);
  }
  return { scan, findings, counts };
}

function assetChanges(before: Asset[] = [], after: Asset[] = []): AssetChange[] {
  const changes = new Map<string, AssetChange>();
  for (const side of ["before", "after"] as const) {
    for (const a of side === "before" ? before : after) {
      if (
        !nonempty(a?.algorithm) ||
        !nonempty(a.kind) ||
        !nonempty(a.posture) ||
        (a.parameterSet !== undefined && !nonempty(a.parameterSet)) ||
        !count(a.count)
      )
        throw new TypeError(`Invalid asset in ${side} qScan report`);
      const { algorithm, parameterSet, kind, posture } = a;
      const key = JSON.stringify([algorithm, parameterSet, kind, posture]);
      const row = changes.get(key) ?? {
        algorithm,
        ...(parameterSet ? { parameterSet } : {}),
        kind,
        posture,
        ...delta(0, 0),
      };
      row[side] += a.count;
      if (!count(row[side])) throw new TypeError("Invalid inventory total");
      row.delta = row.after - row.before;
      changes.set(key, row);
    }
  }
  return [...changes.values()].filter((row) => row.delta !== 0);
}

function groups(findings: FindingOccurrence[]) {
  const result = new Map<string, Map<Severity, FindingOccurrence[]>>();
  for (const f of findings) {
    // Include path and rule even if a caller supplied the fingerprint.
    const key = JSON.stringify([f.ruleId, f.file, f.fingerprint]);
    const bucket = result.get(key) ?? new Map<Severity, FindingOccurrence[]>();
    const rows = bucket.get(f.severity) ?? [];
    rows.push(f);
    bucket.set(f.severity, rows);
    result.set(key, bucket);
  }
  return result;
}

/**
 * Compare two raw scan results or qScan JSON reports. Preserves multiplicity
 * and matches identical severities first so duplicate reordering is harmless.
 */
export function compareScans(before: unknown, after: unknown): ScanComparison {
  const warnings: string[] = [];
  const a = readSnapshot(before, "Before", warnings);
  const b = readSnapshot(after, "After", warnings);
  if (a.scan.root !== b.scan.root) warnings.push("Scan roots differ");
  if (a.scan.toolVersion !== b.scan.toolVersion) warnings.push("Scanner versions differ");
  if (
    a.scan.scope?.settings !== b.scan.scope?.settings ||
    a.scan.scope?.audit !== b.scan.scope?.audit
  )
    warnings.push("Scan settings differ");
  if (
    a.scan.filesScanned > b.scan.filesScanned ||
    (a.scan.analyzedFiles ?? 0) > (b.scan.analyzedFiles ?? 0)
  )
    warnings.push("Fewer files covered in the later scan");

  const persisting: FindingOccurrence[] = [];
  const removed: FindingOccurrence[] = [];
  const added: FindingOccurrence[] = [];
  const severityChanges: ScanComparison["severityChanges"] = [];
  const left = groups(a.findings);
  const right = groups(b.findings);
  for (const key of new Set([...left.keys(), ...right.keys()])) {
    const old: FindingOccurrence[] = [];
    const next: FindingOccurrence[] = [];
    for (const severity of SEVERITY_ORDER) {
      const x = left.get(key)?.get(severity) ?? [];
      const y = right.get(key)?.get(severity) ?? [];
      const same = Math.min(x.length, y.length);
      for (let i = 0; i < same; i++) persisting.push(y[i]);
      for (let i = same; i < x.length; i++) old.push(x[i]);
      for (let i = same; i < y.length; i++) next.push(y[i]);
    }
    const changed = Math.min(old.length, next.length);
    for (let i = 0; i < changed; i++) {
      persisting.push(next[i]);
      severityChanges.push({ before: old[i], after: next[i] });
    }
    for (let i = changed; i < old.length; i++) removed.push(old[i]);
    for (let i = changed; i < next.length; i++) added.push(next[i]);
  }

  const comparable = warnings.length === 0;
  const first = a.scan.inventory;
  const last = b.scan.inventory;
  const bySeverity = {} as Record<Severity, Delta>;
  for (const s of SEVERITY_ORDER) bySeverity[s] = delta(a.counts.get(s) ?? 0, b.counts.get(s) ?? 0);
  return {
    comparable,
    warnings,
    introduced: comparable ? added : [],
    resolved: comparable ? removed : [],
    persisting,
    severityChanges,
    onlyBefore: comparable ? [] : removed,
    onlyAfter: comparable ? [] : added,
    score: delta(first.readinessScore, last.readinessScore),
    hndl: delta(first.hndlCount, last.hndlCount),
    bySeverity,
    assets: assetChanges(first.assets, last.assets),
  };
}

/** Human-readable summary. The JSON result contains every occurrence. */
export function formatScanComparison(diff: ScanComparison): string {
  const change = (d: Delta) => `${d.before} → ${d.after} (${d.delta > 0 ? "+" : ""}${d.delta})`;
  const lines = ["qScan comparison"];
  if (!diff.comparable) lines.push("Observations only. " + diff.warnings.join(". ") + ".");
  lines.push(
    `Readiness ${change(diff.score)}   HNDL ${change(diff.hndl)}`,
    `${diff.persisting.length} persisting, including ${diff.severityChanges.length} severity changes`,
  );
  const row = (f: FindingOccurrence) =>
    `${f.severity} ${JSON.stringify(f.ruleId)} ${JSON.stringify(f.file)}:${f.line}`;
  function section<T>(label: string, items: T[], show: (v: T) => string) {
    lines.push(`${label} (${items.length})`);
    for (const item of items.slice(0, 20)) lines.push("  " + show(item));
    if (items.length > 20) lines.push("  … use --format json for all entries");
  }
  if (diff.comparable) {
    section("Introduced", diff.introduced, row);
    section("Resolved", diff.resolved, row);
  } else {
    section("Only before", diff.onlyBefore, row);
    section("Only after", diff.onlyAfter, row);
  }
  section(
    "Severity changes",
    diff.severityChanges,
    (c) => `${c.before.severity} → ${row(c.after)}`,
  );
  section(
    "Inventory changes",
    diff.assets,
    (a) =>
      `${JSON.stringify([a.algorithm, a.parameterSet, a.kind, a.posture].filter(Boolean))} ${change(a)}`,
  );
  return lines.join("\n");
}
