import { lstat, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import {
  buildCryptoAgilityManifestV2,
  encodeCryptoAgilityManifestV2,
  parseBoundedJson,
  verifyCryptoAgilityManifestV2,
} from "@quantakrypto/core";
import type { ManifestValidation } from "@quantakrypto/core";
import type { ParsedCryptoAgilityEmitV2, ParsedCryptoAgilityVerify } from "./args.js";
import { runCryptoAgilityEmit } from "./index.js";
import { readBoundedFile } from "./local-json.js";

/** Emit the bridge document without touching any existing evidence. */
export async function emitV2(args: ParsedCryptoAgilityEmitV2): Promise<string> {
  const { repository, commit, expiresAt, options, source } = args;
  const profiles = parseBoundedJson(await readBoundedFile(args.profiles));
  const raw = source
    ? await readBoundedFile(source)
    : Buffer.from((await runCryptoAgilityEmit({ ...options, repository, commit })).manifest + "\n");
  const encoded = encodeCryptoAgilityManifestV2(
    buildCryptoAgilityManifestV2(raw, { repository, commit, expiresAt, profiles }),
  );
  const output = options.output;
  const sidecar = resolve(output ? dirname(output) : ".", "qscan-v1.json");
  if (output) {
    if (resolve(output) === sidecar)
      throw new Error("output path reserved for qscan-v1.json evidence");
    // Fail early before creating the sidecar. Exclusive creation below also
    // covers races, symlinks and hard links to the supplied inputs.
    const exists = await lstat(output).catch((e: NodeJS.ErrnoException) => {
      if (e.code !== "ENOENT") throw e;
    });
    if (exists) throw new Error("refusing to overwrite an existing v2 output path");
  }
  // A conversion to stdout is a pure filter. When producing a file pair,
  // the evidence URI must resolve to exactly the original bytes.
  if (!source || (output && resolve(source) !== sidecar)) {
    await writeFile(sidecar, raw, { flag: "wx", mode: 0o600 });
    if (!options.quiet) process.stderr.write(`qscan: wrote exact scan evidence to ${sidecar}\n`);
  }
  if (output) await writeFile(output, encoded, { flag: "wx", mode: 0o600 });
  return encoded;
}

export async function verifyV2(args: ParsedCryptoAgilityVerify): Promise<ManifestValidation> {
  const bytes = await readBoundedFile(args.file);
  const source = await readBoundedFile(args.source);
  const declarations = args.profiles ? await readBoundedFile(args.profiles) : undefined;
  try {
    return verifyCryptoAgilityManifestV2(parseBoundedJson(bytes), source, {
      repository: args.repository,
      commit: args.commit,
      expiresAt: args.expiresAt,
      profiles: declarations ? parseBoundedJson(declarations) : undefined,
    });
  } catch (e) {
    return { valid: false, errors: [e instanceof Error ? e.message : String(e)] };
  }
}
