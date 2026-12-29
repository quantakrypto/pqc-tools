import { realpath, stat } from "node:fs/promises";
import { sep } from "node:path";
import { readScanSnapshot } from "@quantakrypto/qscan";
import { compareScans, type ScanResult } from "@quantakrypto/core";

/** The prior report may be supplied by a PR. Only counts and fixed descriptions go to Markdown. */
export async function historySummary(
  workspace: string,
  previous: string,
  output: string,
  current: ScanResult,
): Promise<string> {
  const root = await realpath(workspace);
  const input = await realpath(previous);
  if (!input.startsWith(root + sep)) throw new Error("compare-with escapes the workspace");
  const from = await stat(input);
  const to = await stat(output).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== "ENOENT") throw error;
    return undefined;
  });
  if (!from.isFile() || (to && to.dev === from.dev && to.ino === from.ino))
    throw new Error("compare-with must be a file separate from output");
  let before: unknown;
  try {
    before = await readScanSnapshot(input);
  } catch {
    throw new Error("Invalid JSON in compare-with (expected a readable report up to 64 MiB)");
  }
  const diff = compareScans(before, current);
  const lines = ["", "### Historical comparison", ""];
  if (!diff.comparable) lines.push("Observations only. " + diff.warnings.join(". ") + ".", "");
  lines.push(
    diff.comparable
      ? `${diff.introduced.length} introduced, ${diff.resolved.length} resolved.`
      : `${diff.onlyBefore.length} seen only before, ${diff.onlyAfter.length} seen only after.`,
    `${diff.persisting.length} persisting, including ${diff.severityChanges.length} severity changes.`,
    "",
    `Readiness ${diff.score.before} → ${diff.score.after} · HNDL ${diff.hndl.before} → ${diff.hndl.after} · ${diff.assets.length} inventory changes.`,
  );
  return lines.join("\n");
}
