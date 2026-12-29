import { readBoundedFile } from "./local-json.js";
import { parseArgs } from "node:util";
import { parseBoundedJson, compareScans, formatScanComparison } from "@quantakrypto/core";

const usage = "Usage: qscan diff <before.json> <after.json> [--format human|json]";

export async function readScanSnapshot(file: string): Promise<unknown> {
  const limit = 64 * 1024 * 1024;
  const data = await readBoundedFile(file, limit);
  try {
    return parseBoundedJson(data, limit, 32);
  } catch {
    throw new TypeError(`Invalid JSON in ${file}`);
  }
}

/** Offline comparison. Does not load project configuration or run detectors. */
export async function runDiff(argv: readonly string[]): Promise<string> {
  const { values, positionals } = parseArgs({
    args: [...argv],
    allowPositionals: true,
    options: {
      format: { type: "string", default: "human" },
      help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) return usage;
  if (positionals.length !== 2 || (values.format !== "human" && values.format !== "json"))
    throw new TypeError(usage);
  const [before, after] = await Promise.all(positionals.map(readScanSnapshot));
  const diff = compareScans(before, after);
  return values.format === "json" ? JSON.stringify(diff, null, 2) : formatScanComparison(diff);
}
