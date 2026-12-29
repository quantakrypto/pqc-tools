import { writeFile } from "node:fs/promises";
import { buildDependencyInventory, parseBoundedJson } from "@quantakrypto/core";
import type { ParsedDependencies } from "./args.js";
import { assertNewOutput, readBoundedFile } from "./local-json.js";

/** Read all inputs and validate local evidence before any opt-in network call. */
export async function runDependencies(args: ParsedDependencies) {
  if (args.output) await assertNewOutput(args.output);
  const maxBytes = 8_388_608;
  const input = args.file
    ? parseBoundedJson(await readBoundedFile(args.file, maxBytes), maxBytes, 80)
    : args.purls;
  const cboms: Buffer[] = [];
  let total = 0;
  for (const file of args.cboms) {
    const bytes = await readBoundedFile(file, maxBytes);
    total += bytes.byteLength;
    if (total > 32 * 1024 * 1024) throw new Error("local CBOMs exceed 32 MiB");
    cboms.push(bytes);
  }
  const inventory = buildDependencyInventory(input, cboms);
  let report: string;
  let complete = true;
  if (args.approved.length) {
    const { lookupOpenCbom } = await import("./opencbom.js");
    const result = await lookupOpenCbom(inventory, args.approved);
    complete = result.lookup.complete;
    report = JSON.stringify(result, null, 2) + "\n";
  } else report = JSON.stringify(inventory, null, 2) + "\n";
  if (args.output) await writeFile(args.output, report, { flag: "wx", mode: 0o600 });
  return { report, complete };
}
