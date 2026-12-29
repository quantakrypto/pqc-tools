import type { Confidence, Finding, ScanCoverage, ScanSkips } from "./types.js";

export function emptySkips(): ScanSkips {
  return {
    unreadable: 0,
    oversized: 0,
    generated: 0,
    binary: 0,
    excluded: 0,
    ignoredDirectories: 0,
    symlinks: 0,
  };
}

/** Counts reflect detector confidence labels, never a probability of safety. */
export function findingConfidenceCounts(findings: readonly Finding[]): Record<Confidence, number> {
  const counts = { high: 0, medium: 0, low: 0 };
  for (const finding of findings) counts[finding.confidence]++;
  return counts;
}

export function scanCoverage(
  filesScanned: number,
  analyzed: number,
  scopes: { source: boolean; deps: boolean; config: boolean },
  skipped: ScanSkips,
  findings: readonly Finding[],
): ScanCoverage {
  const sourceEnabled = scopes.source;
  const sourceFiles = sourceEnabled ? analyzed : 0;
  const incomplete =
    !(scopes.source || scopes.config || scopes.deps) ||
    skipped.unreadable ||
    skipped.generated ||
    skipped.oversized ||
    (sourceEnabled && !sourceFiles);
  return {
    status: !filesScanned ? "empty" : incomplete ? "partial" : "complete",
    filesScanned,
    sourceEnabled,
    sourceFiles,
    skipped,
    byConfidence: findingConfidenceCounts(findings),
    auditDiagnostics: 0,
  };
}

/** Summarize coverage without paths or source text across CLI, MCP and CI. */
export function describeCoverage(coverage: ScanCoverage): string {
  const {
    status,
    filesScanned,
    sourceEnabled,
    sourceFiles,
    skipped,
    byConfidence: c,
    auditDiagnostics,
  } = coverage;
  const source = sourceEnabled
    ? `${sourceFiles}/${filesScanned} files in supported source languages`
    : `source disabled, ${filesScanned} files scanned`;
  const reasons = [
    [skipped.unreadable, "unreadable"],
    [skipped.oversized, "oversized"],
    [skipped.generated, "generated or minified"],
    [skipped.binary, "binary"],
    [skipped.excluded, "excluded entries"],
    [skipped.ignoredDirectories, "ignored directories"],
    [skipped.symlinks, "symlinks"],
    [auditDiagnostics, "audit diagnostics"],
  ]
    .filter(([n]) => n)
    .map(([n, label]) => `${n} ${label}`);
  return [
    `Coverage ${status}`,
    source,
    ...reasons,
    `Finding confidence (all) ${c.high} high, ${c.medium} medium, ${c.low} low`,
  ].join(" · ");
}
