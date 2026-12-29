import {
  buildInventory,
  detectFile,
  detectors,
  inventoryFile,
  isBinaryPath,
  isManifestFile,
  looksMinified,
  meetsThreshold,
  sarifLevel,
} from "@quantakrypto/core";
export const maxFileBytes = 512 * 1024;

/** Project a finding onto the small set of fields used by the editor. */
export function problem(finding) {
  const { severity, message, title, remediation, ruleId, confidence, location, hndl } = finding;
  return {
    ruleId,
    level: sarifLevel(severity),
    line: Math.max(0, location.line - 1),
    column: Math.max(0, (location.column ?? 1) - 1),
    text: [
      title,
      message,
      remediation,
      `${severity} severity · ${confidence} confidence${hndl ? " · harvest now, decrypt later" : ""}`,
    ]
      .filter(Boolean)
      .join("\n"),
  };
}
export function problems(findings, threshold) {
  return findings.filter((f) => meetsThreshold(f.severity, threshold)).map(problem);
}
export function inspectText(path, text, threshold) {
  if (
    isBinaryPath(path) ||
    Buffer.byteLength(text) > maxFileBytes ||
    text.includes("\0") ||
    (!isManifestFile(path) && looksMinified(text))
  )
    return undefined;
  const findings = detectFile(path, text, detectors, { source: true, config: true, deps: true });
  const assets = buildInventory(findings, inventoryFile(path, text)).assets ?? [];
  return { problems: problems(findings, threshold), assets };
}
export function assetLabel(asset) {
  const { algorithm, parameterSet } = asset;
  return !parameterSet || algorithm.includes(parameterSet)
    ? algorithm
    : `${algorithm}-${parameterSet}`;
}
