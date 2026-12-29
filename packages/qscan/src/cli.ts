#!/usr/bin/env node
/**
 * qScan command-line entry point.
 *
 * Thin shell over the programmatic API in `./index.ts`:
 *   parse argv → runQscan → print/write report → process.exit(code).
 *
 * All policy (scanning, baseline, thresholds, rendering) lives in `index.ts`;
 * this file only deals with argv, stdout/stderr, files, and exit codes.
 */

import { realpathSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import process from "node:process";
import { fileURLToPath } from "node:url";

import { ConfigError } from "@quantakrypto/core";

import { emitV2, verifyV2 } from "./agility-v2.js";
import { ArgError, parseArgs } from "./args.js";
import type { ParsedArgs, QscanOptions } from "./args.js";
import { resolveColor } from "./color.js";
import { resolveConfig } from "./config.js";
import { runDiff } from "./diff.js";
import { runDependencies } from "./dependency-cli.js";
import { HELP_TEXT, versionLine } from "./help.js";
import {
  EXIT,
  runCryptoAgilityEmit,
  runCryptoAgilityValidate,
  runHndlInit,
  runQscan,
} from "./index.js";
import type { QscanRun } from "./index.js";

/** Run the CLI and return the desired process exit code (never throws). */
export async function main(argv: readonly string[]): Promise<number> {
  if (argv[0] === "diff") {
    try {
      await writeStdout((await runDiff(argv.slice(1))) + "\n");
      return EXIT.OK;
    } catch (err) {
      process.stderr.write(
        "qscan diff: " + (err instanceof Error ? err.message : String(err)) + "\n",
      );
      return EXIT.ERROR;
    }
  }
  let parsed: ParsedArgs;
  try {
    parsed = parseArgs(argv);
  } catch (err) {
    if (err instanceof ArgError) {
      process.stderr.write(`qscan: ${err.message}\n`);
      process.stderr.write(`Run "qscan --help" for usage.\n`);
      return EXIT.ERROR;
    }
    throw err;
  }

  if (parsed.kind === "help") {
    process.stdout.write(HELP_TEXT);
    return EXIT.OK;
  }
  if (parsed.kind === "version") {
    process.stdout.write(`${versionLine()}\n`);
    return EXIT.OK;
  }

  if (parsed.kind === "dependencies") {
    try {
      const { report, complete } = await runDependencies(parsed);
      if (!parsed.output) await writeStdout(report);
      if (!complete) {
        process.stderr.write(
          "qscan: OpenCBOM lookup incomplete. The report retains local evidence and marks unknown packages.\n",
        );
        return EXIT.ERROR;
      }
      return EXIT.OK;
    } catch (err) {
      process.stderr.write("qscan: " + (err instanceof Error ? err.message : String(err)) + "\n");
      return EXIT.ERROR;
    }
  }

  // `qscan hndl init`: scaffold an hndl.yml from a seeding scan. Refuses to
  // overwrite an existing file.
  if (parsed.kind === "hndl-init") {
    try {
      const init = await runHndlInit(parsed.options);
      if (init.exists) {
        process.stderr.write(
          `qscan: ${init.path} already exists; refusing to overwrite. Edit it, or remove it and re-run.\n`,
        );
        return EXIT.ERROR;
      }
      await writeFile(init.path, init.content, "utf8");
      process.stderr.write(
        `qscan: wrote ${init.path} (seeded from ${init.seededFindings} data-adjacent finding(s) of ${init.findingsScanned} scanned).\n`,
      );
      process.stderr.write(
        `qscan: review the assets, then run "qscan ${parsed.options.path} --hndl" for exposure scores.\n`,
      );
      return EXIT.OK;
    } catch (err) {
      if (isErrno(err) && err.code === "ENOENT") {
        process.stderr.write(`qscan: path not found: ${parsed.options.path}\n`);
        return EXIT.ERROR;
      }
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`qscan: ${message}\n`);
      return EXIT.ERROR;
    }
  }

  if (parsed.kind === "crypto-agility-emit-v2" || parsed.kind === "crypto-agility-verify") {
    try {
      if (parsed.kind === "crypto-agility-emit-v2") {
        const encoded = await emitV2(parsed);
        if (!parsed.options.output) await writeStdout(encoded);
      } else {
        const validation = await verifyV2(parsed);
        if (!validation.valid) {
          process.stderr.write("qscan: " + validation.errors.join("\n") + "\n");
          return EXIT.FINDINGS;
        }
        process.stdout.write(
          "qscan: v2 manifest matches the supplied local qScan source. Signer identity and live deployment remain unverified.\n",
        );
      }
      return EXIT.OK;
    } catch (err) {
      process.stderr.write("qscan: " + (err instanceof Error ? err.message : String(err)) + "\n");
      return EXIT.ERROR;
    }
  }

  // `qscan crypto-agility emit` / `--crypto-agility`: derive a posture manifest and
  // write it to stdout (or `--output`). Additive: always exits 0, never consulting
  // the severity threshold.
  if (parsed.kind === "crypto-agility-emit") {
    try {
      const { manifest } = await runCryptoAgilityEmit(parsed.options);
      const out = manifest.endsWith("\n") ? manifest : `${manifest}\n`;
      if (parsed.options.output) {
        await writeFile(parsed.options.output, out, "utf8");
        if (!parsed.options.quiet) {
          process.stderr.write(
            `qscan: wrote crypto-agility manifest to ${parsed.options.output}\n`,
          );
        }
      } else {
        await writeStdout(out);
      }
      return EXIT.OK;
    } catch (err) {
      if (isErrno(err) && err.code === "ENOENT") {
        const missing = typeof err.path === "string" && err.path ? err.path : parsed.options.path;
        process.stderr.write(`qscan: path not found: ${missing}\n`);
        return EXIT.ERROR;
      }
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`qscan: ${message}\n`);
      return EXIT.ERROR;
    }
  }

  // `qscan crypto-agility validate <file>`: check a LOCAL manifest against the
  // schema. Exit 0 when valid, 1 when the manifest is invalid, 2 on an I/O error.
  if (parsed.kind === "crypto-agility-validate") {
    let validation;
    try {
      validation = await runCryptoAgilityValidate(parsed.file);
    } catch (err) {
      if (isErrno(err) && err.code === "ENOENT") {
        process.stderr.write(`qscan: path not found: ${parsed.file}\n`);
        return EXIT.ERROR;
      }
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`qscan: ${message}\n`);
      return EXIT.ERROR;
    }
    if (validation.valid) {
      process.stdout.write(`qscan: ${parsed.file} is a valid crypto-agility manifest\n`);
      return EXIT.OK;
    }
    process.stderr.write(`qscan: ${parsed.file} is not a valid crypto-agility manifest:\n`);
    for (const e of validation.errors) {
      process.stderr.write(`  - ${e}\n`);
    }
    return EXIT.FINDINGS;
  }

  // Resolve `quantakrypto.config.json` (flags > config > defaults) before scanning.
  let options: QscanOptions;
  try {
    const resolved = await resolveConfig(parsed.options, parsed.explicit);
    options = resolved.options;
    if (!options.quiet) {
      for (const w of resolved.warnings) {
        process.stderr.write(`qscan: config warning: ${w}\n`);
      }
      if (resolved.configPath) {
        process.stderr.write(`qscan: using config ${resolved.configPath}\n`);
      }
    }
  } catch (err) {
    if (err instanceof ConfigError) {
      process.stderr.write(`qscan: ${err.message}\n`);
      return EXIT.ERROR;
    }
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`qscan: ${message}\n`);
    return EXIT.ERROR;
  }

  // Color policy: --color/--no-color > NO_COLOR/FORCE_COLOR > interactive stdout.
  // Color is decoration only (every signal is also text), so this is purely an
  // accessibility / pipe-safety control. See resolveColor for the precedence.
  const color = resolveColor({
    choice: options.colorChoice,
    format: options.format,
    toFile: Boolean(options.output),
    isTTY: Boolean(process.stdout.isTTY),
    env: { NO_COLOR: process.env.NO_COLOR, FORCE_COLOR: process.env.FORCE_COLOR },
  });

  let run: QscanRun;
  try {
    run = await runQscan(options, { color });
  } catch (err) {
    // A missing file is the most common failure; a raw "ENOENT: no such file or
    // directory, stat '…'" reads like a tool bug. Turn it into a plain, actionable
    // line (still exit 2). Report the ACTUAL missing path from `err.path` when present
    // — an ENOENT can come from `--policy`, `--baseline`, or `--write-baseline`, not
    // just the scan path, and blaming the (existing) scan path misdirects the user.
    if (isErrno(err) && err.code === "ENOENT") {
      const missing = typeof err.path === "string" && err.path ? err.path : options.path;
      process.stderr.write(`qscan: path not found: ${missing}\n`);
      return EXIT.ERROR;
    }
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`qscan: ${message}\n`);
    return EXIT.ERROR;
  }

  if (!options.quiet && options.requireCoverage && run.result.coverage?.status !== "complete") {
    process.stderr.write(
      `qscan: required coverage is ${run.result.coverage?.status ?? "unknown"}\n`,
    );
  }
  if (!options.quiet && run.auditDiagnostics) {
    for (const d of run.auditDiagnostics) {
      process.stderr.write(`qscan: audit: ${d}\n`);
    }
  }

  // --write-baseline: report what was written and stop.
  if (run.baselineWritten) {
    if (!options.quiet) {
      const n = run.baselineWritten.fingerprints.length;
      process.stderr.write(
        `qscan: wrote baseline with ${n} fingerprint${n === 1 ? "" : "s"} to ${options.writeBaseline}\n`,
      );
    }
    return run.exitCode;
  }

  const report = run.report ?? "";
  try {
    if (options.output) {
      await writeFile(options.output, report.endsWith("\n") ? report : `${report}\n`, "utf8");
      if (!options.quiet) {
        process.stderr.write(`qscan: wrote ${options.format} report to ${options.output}\n`);
      }
    } else if (!options.quiet || options.format !== "human") {
      // In quiet mode we still emit machine formats to stdout (the point of a
      // pipe), but suppress the human banner.
      await writeStdout(report.endsWith("\n") ? report : `${report}\n`);
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`qscan: ${message}\n`);
    return EXIT.ERROR;
  }

  if (!options.quiet && run.suppressed.length > 0) {
    process.stderr.write(`qscan: suppressed ${run.suppressed.length} finding(s) via baseline\n`);
  }

  return run.exitCode;
}

/** True for Node system errors (fs/os), which carry a string `code` like `ENOENT`. */
function isErrno(err: unknown): err is NodeJS.ErrnoException {
  return err instanceof Error && typeof (err as NodeJS.ErrnoException).code === "string";
}

/**
 * Write to stdout, awaiting `drain` when the kernel buffer is full.
 *
 * `process.stdout.write` returns `false` when the OS buffer can't accept the
 * whole chunk (typical for large reports down a pipe or file redirect). If the
 * process then exits before the buffer flushes, the tail of the report is lost.
 * When the write is not fully flushed we wait for the `drain` event, so the
 * bytes are handed to the OS before we return and the report is never
 * truncated, regardless of how the caller exits. A fully-flushed write (the
 * common case, and a TTY) resolves synchronously on the next microtask.
 */
function writeStdout(chunk: string): Promise<void> {
  const flushed = process.stdout.write(chunk);
  if (flushed) return Promise.resolve();
  return new Promise((resolve) => process.stdout.once("drain", resolve));
}

/**
 * True when this module is the program's entry point. Resolves symlinks so the
 * check also holds when launched via the `qscan` bin shim in node_modules/.bin
 * (npm symlinks it) or through /tmp -> /private/tmp on macOS — otherwise
 * `npx @quantakrypto/qscan` (and `npm i -g`) would be a silent no-op.
 */
function isMainModule(): boolean {
  const argv1 = process.argv[1];
  if (argv1 === undefined) return false;
  const thisPath = fileURLToPath(import.meta.url);
  try {
    return realpathSync(argv1) === realpathSync(thisPath);
  } catch {
    return argv1 === thisPath;
  }
}

// Only auto-run when invoked as a script (not when imported by a test).
const invokedDirectly = isMainModule();

if (invokedDirectly) {
  main(process.argv.slice(2))
    .then((code) => {
      // Set the exit code and return WITHOUT calling process.exit(): a bare
      // process.exit() tears down the event loop before stdout's async buffer
      // drains, truncating large SARIF/JSON reports written to a pipe or file
      // redirect. Letting the loop empty naturally lets the buffer flush first.
      process.exitCode = code;
    })
    .catch((err) => {
      const message = err instanceof Error ? (err.stack ?? err.message) : String(err);
      process.stderr.write(`qscan: fatal: ${message}\n`);
      process.exitCode = EXIT.ERROR;
    });
}
