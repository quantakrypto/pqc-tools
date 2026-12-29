/**
 * Zero-dependency command-line argument parsing for qScan.
 *
 * Hand-rolled rather than pulled from a library to keep the package free of
 * runtime dependencies. The grammar is deliberately small: long flags
 * (`--flag`, `--flag value`, `--flag=value`), a couple of short aliases
 * (`-o`, `-v`, `-h`), repeatable `--ignore`, and a single optional positional
 * path. Unknown flags are a usage error.
 */

import { parseArgs as parseNodeArgs } from "node:util";
import {
  meetsThreshold,
  SEVERITY_ORDER,
  severityRank,
  standardsProfileIds,
} from "@quantakrypto/core";
import type { ContextLevel, ReportFormat, SecurityTier, Severity } from "@quantakrypto/core";
import type { ColorChoice } from "./color.js";

/** Valid context levels for `--context` (how much source triage/remediate sends). */
const CONTEXT_LEVELS: readonly ContextLevel[] = ["metadata", "snippet", "function", "file"];
/** Valid CNSA security tiers for `--tier` (report migration-target guidance). */
const SECURITY_TIERS: readonly SecurityTier[] = ["category-3", "category-5"];
/** Valid `--llm-provider` values. */
const LLM_PROVIDERS = ["anthropic", "openai-compatible"] as const;
export type LlmProvider = (typeof LLM_PROVIDERS)[number];

// Severity ordering, ranking, and threshold logic are the monorepo's single
// source of truth in `@quantakrypto/core`. Re-export them here so existing
// `@quantakrypto/qscan` callers (and tests) keep importing them from `./args.js`
// without qScan maintaining a second, drift-prone copy.
export { meetsThreshold, SEVERITY_ORDER, severityRank };

/**
 * Output formats qScan accepts on the command line. Extends core's
 * {@link ReportFormat} with `"cbom"` (a CycloneDX cryptographic bill of
 * materials), `"evidence"` (ISO A.8.24 readiness report), and `"vex"` (an
 * OpenVEX 0.2.0 document) — all rendered locally via core (`toCbom`,
 * `buildReadinessReport`, `toOpenVex`).
 */
export type QscanFormat = ReportFormat | "cbom" | "evidence" | "vex";

const FORMATS: readonly QscanFormat[] = ["human", "json", "sarif", "cbom", "evidence", "vex"];

/** Fully-resolved options the CLI/programmatic runner operates on. */
export interface QscanOptions {
  /** Directory or file to scan. */
  path: string;
  /** Report format. */
  format: QscanFormat;
  /** Write the report to this file instead of stdout, when set. */
  output?: string;
  /** External CBOM files to merge into the `--cbom` output (CycloneDX bom-link). */
  mergeCboms?: string[];
  /** Findings at or above this severity cause a non-zero exit. */
  severityThreshold: Severity;
  /** Scan source files for inline crypto usage. */
  source: boolean;
  /** Scan dependency manifests for vulnerable libraries. */
  dependencies: boolean;
  /** Scan config files (TLS/certificates). */
  config: boolean;
  /** Extra exclude patterns (repeatable `--ignore`). */
  ignore: string[];
  /**
   * Restrict the walk to paths matching one of these include patterns
   * (repeatable `--include`). When empty, every non-excluded file is scanned.
   */
  include: string[];
  /** Max file size to read, in bytes (`--max-file-size`). */
  maxFileSize?: number;
  /** Disable the built-in ignore list (`--no-default-ignores`). */
  noDefaultIgnores: boolean;
  /** Compliance mandates to gate findings against (repeatable `--mandate <id>`). */
  mandates: string[];
  /** Fail early when a mandate deadline is within this many months (`--lead-months`). */
  leadMonths?: number;
  /** Fail on any mandate-prohibited finding now, ignoring the deadline (`--fail-now`). */
  failNow: boolean;
  /** Scan minified/generated/bundled files instead of skipping them. */
  scanMinified: boolean;
  /** Require complete coverage of the requested scan scope. */
  requireCoverage?: boolean;
  /** Explicit local detector pack paths. Never auto-discovered. */
  detectorPackFiles?: string[];
  /**
   * Incremental mode: scan only the files git reports as changed
   * (`--changed`), optionally relative to {@link since}.
   */
  changed: boolean;
  /** Git ref/range the `--changed` diff is taken against (`--since`). */
  since?: string;
  /** Route the scan through core's worker-thread pool (`--parallel`). */
  parallel: boolean;
  /**
   * Worker count for parallel scanning (`--concurrency`). Implies parallel.
   * A value of 0 or 1 forces the in-process serial path.
   */
  concurrency?: number;
  /** Suppress findings whose fingerprint is in this baseline file. */
  baseline?: string;
  /** Write current findings as a baseline to this file, then exit 0. */
  writeBaseline?: string;
  /** Suppress the human summary banner (still writes reports/output files). */
  quiet: boolean;
  /**
   * ANSI color policy for the human report (`--color` / `--no-color`). `"auto"`
   * (default) colors only a live terminal and honors `NO_COLOR` / `FORCE_COLOR`;
   * see {@link resolveColor}. Color is decoration only — never the sole signal.
   */
  colorChoice: ColorChoice;
  /** How many findings the human report lists (`--top N`). Default: 5. */
  topN?: number;
  /** Rule ids to suppress (from `quantakrypto.config.json` `disabledRules`). */
  disabledRules?: string[];
  /** Content-hash scan cache path (`--cache [path]`); reuse unchanged files. */
  cacheFile?: string;
  /** Run the BYOK LLM triage pass (`--triage`): annotate + re-sort, never suppress. */
  triage: boolean;
  /** Only triage findings at/above this seriousness (`--triage-floor`). Default: medium. */
  triageFloor?: Severity;
  /** Cap findings sent to the LLM during triage (`--max-findings`; spend guard). */
  maxFindings?: number;
  /** CNSA security tier for the migration-targets footer (`--tier`). Default: none. */
  tier?: SecurityTier;
  /**
   * Standards regime the migration guidance is tailored to (`--profile`): one of the
   * built-in ids (nist / cnsa-2.0 / bsi-tr-02102 / anssi / uk-ncsc). Default: none
   * (`--tier` maps to a profile for back-compat). Governs parameter sets, deadlines,
   * and the hybrid stance surfaced in remediation.
   */
  profile?: string;
  /** Org cryptography policy file (`--policy`) for the evidence report's §4 verdicts. */
  policy?: string;
  /**
   * External signer command for the evidence attestation (`--sign`). The report's
   * contentHash is piped to it on stdin; its stdout is recorded as the detached
   * signature. Only valid with `--format evidence`.
   */
  sign?: string;
  /** External RFC-3161 timestamper command for the evidence attestation (`--timestamp`). */
  timestamp?: string;
  /** How much source context leaves the machine (`--context`). Default: snippet. */
  contextLevel?: ContextLevel;
  /** Print the exact triage payload and exit without calling the provider (`--dry-run`). */
  dryRun: boolean;
  /** BYOK provider (`--llm-provider`). Default: anthropic. */
  llmProvider?: LlmProvider;
  /** BYOK model id (`--llm-model`). */
  llmModel?: string;
  /**
   * Omit code snippets from the JSON/SARIF report (`--no-snippets`). Passed to
   * core's reporters as `{ redactSnippets: true }`. Snippets of `sensitive`
   * findings are always omitted regardless of this flag.
   */
  noSnippets: boolean;
  /**
   * Explicit path to a `quantakrypto.config.json` (`--config <path>`). Overrides
   * auto-discovery at the scan root. Distinct from `--no-config`, which toggles
   * config/TLS *detector* scanning — this names the config FILE.
   */
  configFile?: string;
  /**
   * Disable `quantakrypto.config.json` auto-discovery (`--no-config-file`). Distinct
   * from `--no-config` (which skips config-file *detectors*).
   */
  noConfigFile: boolean;
  /**
   * Run opt-in supply-chain audit checks (`--audit`): shell out to each present
   * ecosystem's advisory tool (cargo audit / pip-audit / npm audit) for known-
   * vulnerable pinned dependencies, and verify the declared source repository
   * resolves (provenance). Findings merge into the report + exit code; a missing
   * tool or network hiccup degrades to a diagnostic, never a failure.
   */
  audit: boolean;
  /**
   * Compute + emit HNDL (harvest-now-decrypt-later) exposure (`--hndl`). Reads
   * `hndl.yml` at the scan root, scores each finding + a repo summary, and adds
   * the exposure fields to the JSON / SARIF report. Additive: never changes the
   * exit code. See docs/HNDL.md.
   */
  hndl: boolean;
  /**
   * URL to a posture credential recorded in a crypto-agility manifest
   * (`--attestation`). Only consumed by `crypto-agility emit`; recorded verbatim,
   * never fetched (offline boundary). See docs/CRYPTO-AGILITY-MANIFEST.md.
   */
  attestation?: string;
  /**
   * Operator assertion of hybrid post-quantum key exchange for a crypto-agility
   * manifest (`--hybrid-kex` → true, `--no-hybrid-kex` → false). Left undefined,
   * the manifest reports `hybridKexInUse: null` (a static scan cannot observe a
   * negotiated TLS group). Only consumed by `crypto-agility emit`.
   */
  hybridKexInUse?: boolean;
}

/**
 * Option keys that a `quantakrypto.config.json` may also set. When such a key was set
 * by a CLI flag, the flag wins (precedence: flags > config > defaults); when it
 * was left at its default, config may fill it. {@link parseArgs} records which
 * of these keys came from an explicit flag in {@link ParsedRun.explicit}.
 */
export type ConfigurableKey =
  | "severityThreshold"
  | "source"
  | "dependencies"
  | "config"
  | "include"
  | "ignore"
  | "maxFileSize"
  | "noDefaultIgnores"
  | "scanMinified"
  | "baseline";

/** A successful parse: resolved options plus which configurable keys were explicit. */
export interface ParsedRun {
  kind: "run";
  options: QscanOptions;
  /** The set of {@link ConfigurableKey}s the user set via a flag. */
  explicit: Set<ConfigurableKey>;
}

/** The `qscan hndl init` subcommand: scaffold an `hndl.yml`. */
export interface ParsedHndlInit {
  kind: "hndl-init";
  options: QscanOptions;
}

/**
 * Emit a crypto-agility manifest: either `qscan crypto-agility emit [path]` or the
 * `--crypto-agility` flag on a normal scan. Additive: it always exits 0, never
 * consulting the severity threshold.
 */
export interface ParsedCryptoAgilityEmit {
  kind: "crypto-agility-emit";
  options: QscanOptions;
}

/** Validate a local manifest file: `qscan crypto-agility validate <file>`. */
export interface ParsedCryptoAgilityValidate {
  kind: "crypto-agility-validate";
  /** Path to the manifest JSON file to check. */
  file: string;
}

interface AgilityBindingArgs {
  repository: string;
  commit: string;
  profiles?: string;
  expiresAt?: string;
}

export interface ParsedCryptoAgilityEmitV2 extends AgilityBindingArgs {
  kind: "crypto-agility-emit-v2";
  options: QscanOptions;
  source?: string;
  profiles: string;
  expiresAt: string;
}

export interface ParsedCryptoAgilityVerify extends AgilityBindingArgs {
  kind: "crypto-agility-verify";
  file: string;
  source: string;
}

export interface ParsedDependencies {
  kind: "dependencies";
  file?: string;
  purls: string[];
  cboms: string[];
  approved: string[];
  output?: string;
}

/** Result of {@link parseArgs}: either resolved options or a meta action. */
export type ParsedArgs =
  | ParsedRun
  | ParsedDependencies
  | ParsedHndlInit
  | ParsedCryptoAgilityEmit
  | ParsedCryptoAgilityValidate
  | ParsedCryptoAgilityEmitV2
  | ParsedCryptoAgilityVerify
  | { kind: "help" }
  | { kind: "version" };

/** Thrown on malformed input; the CLI maps this to exit code 2. */
export class ArgError extends Error {
  override readonly name = "ArgError";
}

/** Default options, before any flags are applied. */
export function defaultOptions(): QscanOptions {
  return {
    path: ".",
    format: "human",
    severityThreshold: "high",
    source: true,
    dependencies: true,
    config: true,
    ignore: [],
    include: [],
    noDefaultIgnores: false,
    scanMinified: false,
    changed: false,
    parallel: false,
    quiet: false,
    colorChoice: "auto",
    noSnippets: false,
    noConfigFile: false,
    triage: false,
    dryRun: false,
    hndl: false,
    audit: false,
    mandates: [],
    failNow: false,
  };
}

/**
 * Parse a raw argv slice (i.e. without `node` and the script path).
 *
 * @throws {ArgError} On unknown flags, missing values, or invalid enum values.
 */
/** Default scan-cache file when `--cache` is given without a path. */
export const DEFAULT_CACHE_FILE = ".quantakrypto-cache.json";

export function parseArgs(argv: readonly string[]): ParsedArgs {
  if (argv[0] === "dependencies") {
    if (argv.includes("--help") || argv.includes("-h")) return { kind: "help" };
    if (argv.includes("--version") || argv.includes("-v")) return { kind: "version" };
    try {
      const { positionals, values } = parseNodeArgs({
        args: argv.slice(1),
        allowPositionals: true,
        strict: true,
        options: {
          purl: { type: "string", multiple: true },
          cbom: { type: "string", multiple: true },
          opencbom: { type: "string", multiple: true },
          output: { type: "string", short: "o" },
        },
      });
      const purls = values.purl ?? [];
      if (positionals.length > 1 || !!positionals[0] === !!purls.length)
        throw new ArgError("dependencies requires one inventory file or one or more --purl values");
      if ((values.cbom?.length ?? 0) > 100) throw new ArgError("at most 100 local CBOM files");
      return {
        kind: "dependencies",
        file: positionals[0],
        purls,
        cboms: values.cbom ?? [],
        approved: values.opencbom ?? [],
        output: values.output,
      };
    } catch (err) {
      throw new ArgError(err instanceof Error ? err.message : String(err));
    }
  }

  // Subcommand dispatch: `qscan hndl <sub> …`. Only `init` exists today. `--help`
  // / `--version` anywhere still short-circuit to the meta actions (handled by
  // the shared loop below), so `qscan hndl init --help` shows help.
  if (argv[0] === "hndl") {
    const sub = argv[1];
    if (sub === undefined || sub.startsWith("-")) {
      if (sub === "--help" || sub === "-h") return { kind: "help" };
      if (sub === "--version" || sub === "-v") return { kind: "version" };
      throw new ArgError(`"hndl" requires a subcommand (expected: init)`);
    }
    if (sub !== "init") {
      throw new ArgError(`unknown hndl subcommand "${sub}" (expected: init)`);
    }
    const parsed = parseRunArgs(argv.slice(2));
    if (parsed.kind !== "run") return parsed; // --help / --version passthrough
    return { kind: "hndl-init", options: parsed.options };
  }

  // Subcommand dispatch: `qscan crypto-agility <sub> …`.
  //   emit [path]       derive + write a manifest (always exits 0)
  //   validate <file>   check a local manifest against the schema
  if (argv[0] === "crypto-agility") {
    const sub = argv[1];
    if (sub === undefined || sub.startsWith("-")) {
      if (sub === "--help" || sub === "-h") return { kind: "help" };
      if (sub === "--version" || sub === "-v") return { kind: "version" };
      throw new ArgError(
        `"crypto-agility" requires a subcommand (expected: emit, validate, verify)`,
      );
    }
    if (sub === "verify") return parseRunArgs(argv.slice(2), "verify");
    if (sub === "emit") {
      const parsed = parseRunArgs(argv.slice(2), "emit");
      // `--help`/`--version` short-circuit; a redundant `--crypto-agility` flag on
      // the emit subcommand already yields the emit kind (returned as-is).
      if (parsed.kind !== "run") return parsed;
      return { kind: "crypto-agility-emit", options: parsed.options };
    }
    if (sub === "validate") {
      const rest = argv.slice(2);
      if (rest.includes("--help") || rest.includes("-h")) return { kind: "help" };
      if (rest.includes("--version") || rest.includes("-v")) return { kind: "version" };
      const positionals = rest.filter((a) => !(a.startsWith("-") && a !== "-"));
      if (positionals.length !== rest.length)
        throw new ArgError("validate accepts only a local file. Use verify for source binding.");
      if (positionals.length === 0) {
        throw new ArgError(`"crypto-agility validate" requires a manifest file path`);
      }
      if (positionals.length > 1) {
        throw new ArgError(
          `"crypto-agility validate" takes exactly one file (got ${positionals.length})`,
        );
      }
      return { kind: "crypto-agility-validate", file: positionals[0] as string };
    }
    throw new ArgError(
      `unknown crypto-agility subcommand "${sub}" (expected: emit, validate, verify)`,
    );
  }
  return parseRunArgs(argv);
}

const bindingFlags = ["--source", "--repository", "--commit", "--profiles", "--expires-at"];

/** Parse the run-mode grammar (flags + a single optional positional path). */
function parseRunArgs(argv: readonly string[], agility?: "emit" | "verify"): ParsedArgs {
  const binding = new Map<string, string>();
  const flags = new Set<string>();
  const options = defaultOptions();
  const explicit = new Set<ConfigurableKey>();
  let positional: string | undefined;
  // Set by `--crypto-agility`: the whole run becomes a manifest emit (exit 0).
  let emitManifest = false;

  // Manual index walk so flags can consume the following token as a value.
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] as string;

    // `--flag=value` → split into flag + inline value.
    let inlineValue: string | undefined;
    let flag = arg;
    if (arg.startsWith("--") && arg.includes("=")) {
      const eq = arg.indexOf("=");
      flag = arg.slice(0, eq);
      inlineValue = arg.slice(eq + 1);
    }

    /** Consume a value for `flag`: prefer the inline `=value`, else the next token. */
    const takeValue = (): string => {
      if (inlineValue !== undefined) return inlineValue;
      const next = argv[i + 1];
      if (next === undefined || (next.startsWith("-") && next !== "-")) {
        throw new ArgError(`option "${flag}" requires a value`);
      }
      i++;
      return next;
    };

    /**
     * Reject an inline `=value` on a boolean flag. Without this, `--quiet=false`
     * would silently ignore the value and turn the flag ON — the opposite of the
     * caller's intent. Boolean flags take no value, so any `=value` is an error.
     */
    const rejectInlineValue = (): void => {
      if (inlineValue !== undefined) {
        throw new ArgError(`option "${flag}" is a boolean flag and takes no value`);
      }
    };

    if (flag.startsWith("-")) flags.add(flag);
    if (
      agility === "verify" &&
      flag.startsWith("-") &&
      !bindingFlags.includes(flag) &&
      !["--help", "-h", "--version", "-v"].includes(flag)
    )
      throw new ArgError("unknown verify option " + flag);
    if (agility && (bindingFlags.includes(flag) || flag === "--manifest-version")) {
      const value = takeValue();
      if (!value.trim() || binding.has(flag))
        throw new ArgError("expected one nonempty value for " + flag);
      binding.set(flag, value);
      continue;
    }
    switch (flag) {
      case "-h":
      case "--help":
        return { kind: "help" };
      case "-v":
      case "--version":
        return { kind: "version" };

      case "--format":
        options.format = asFormat(takeValue());
        break;
      case "--cbom":
        rejectInlineValue();
        options.format = "cbom";
        break;
      case "--merge":
        // Merge an external CBOM (e.g. a qprobe endpoint CBOM) into the --cbom
        // output via CycloneDX bom-link. Repeatable.
        (options.mergeCboms ??= []).push(takeValue());
        break;
      case "-o":
      case "--output":
        options.output = takeValue();
        break;
      case "--severity-threshold":
        options.severityThreshold = asSeverity(takeValue());
        explicit.add("severityThreshold");
        break;

      case "--no-source":
        rejectInlineValue();
        options.source = false;
        explicit.add("source");
        break;
      case "--no-deps":
        rejectInlineValue();
        options.dependencies = false;
        explicit.add("dependencies");
        break;
      case "--no-config":
        rejectInlineValue();
        options.config = false;
        explicit.add("config");
        break;

      case "--ignore":
        options.ignore.push(takeValue());
        explicit.add("ignore");
        break;
      case "--include":
        options.include.push(takeValue());
        explicit.add("include");
        break;
      case "--max-file-size":
        options.maxFileSize = asInt(takeValue(), "--max-file-size");
        explicit.add("maxFileSize");
        break;
      case "--top":
        options.topN = asInt(takeValue(), "--top");
        break;
      case "--triage":
        rejectInlineValue();
        options.triage = true;
        break;
      case "--triage-floor":
        options.triageFloor = asSeverity(takeValue());
        break;
      case "--max-findings":
        options.maxFindings = asInt(takeValue(), "--max-findings");
        break;
      case "--tier":
        options.tier = asTier(takeValue());
        break;
      case "--profile":
        options.profile = asProfile(takeValue());
        break;
      case "--mandate":
        options.mandates.push(takeValue());
        break;
      case "--lead-months":
        options.leadMonths = asInt(takeValue(), "--lead-months");
        break;
      case "--fail-now":
        rejectInlineValue();
        options.failNow = true;
        break;
      case "--context":
        options.contextLevel = asContextLevel(takeValue());
        break;
      case "--dry-run":
        rejectInlineValue();
        options.dryRun = true;
        break;
      case "--llm-provider":
        options.llmProvider = asProvider(takeValue());
        break;
      case "--llm-model":
        options.llmModel = takeValue();
        break;
      case "--cache": {
        // `--cache` alone uses the default file; `--cache <path>` names it.
        if (inlineValue !== undefined) {
          options.cacheFile = inlineValue;
        } else {
          const next = argv[i + 1];
          if (next !== undefined && !(next.startsWith("-") && next !== "-")) {
            options.cacheFile = next;
            i++;
          } else {
            options.cacheFile = DEFAULT_CACHE_FILE;
          }
        }
        break;
      }
      case "--no-default-ignores":
        rejectInlineValue();
        options.noDefaultIgnores = true;
        explicit.add("noDefaultIgnores");
        break;
      case "--detector-pack":
        (options.detectorPackFiles ??= []).push(takeValue());
        break;
      case "--require-coverage":
        rejectInlineValue();
        options.requireCoverage = true;
        break;
      case "--scan-minified":
        rejectInlineValue();
        options.scanMinified = true;
        explicit.add("scanMinified");
        break;

      // `quantakrypto.config.json` FILE controls (distinct from `--no-config`, which
      // toggles config/TLS *detector* scanning above).
      case "--config":
        options.configFile = takeValue();
        break;
      case "--no-config-file":
        rejectInlineValue();
        options.noConfigFile = true;
        break;

      case "--changed":
        rejectInlineValue();
        options.changed = true;
        break;
      case "--since":
        options.since = takeValue();
        options.changed = true; // --since implies incremental mode
        break;

      case "--parallel":
        rejectInlineValue();
        options.parallel = true;
        break;
      case "--concurrency": {
        const n = asInt(takeValue(), "--concurrency");
        options.concurrency = n;
        // `--concurrency 0` documents "serial": core treats <1 as "auto" (full
        // parallelism), so without this special-case 0 would do the OPPOSITE of
        // what's documented. 0 forces the in-process serial path; any value >= 1
        // implies parallel.
        options.parallel = n >= 1;
        break;
      }

      case "--baseline":
        options.baseline = takeValue();
        explicit.add("baseline");
        break;
      case "--policy":
        options.policy = takeValue();
        break;
      case "--sign":
        options.sign = takeValue();
        break;
      case "--timestamp":
        options.timestamp = takeValue();
        break;
      case "--write-baseline":
        options.writeBaseline = takeValue();
        break;
      case "--quiet":
        rejectInlineValue();
        options.quiet = true;
        break;
      case "--color":
        rejectInlineValue();
        options.colorChoice = "always";
        break;
      case "--no-color":
        rejectInlineValue();
        options.colorChoice = "never";
        break;
      case "--no-snippets":
        rejectInlineValue();
        options.noSnippets = true;
        break;
      case "--hndl":
        rejectInlineValue();
        options.hndl = true;
        break;
      case "--audit":
        rejectInlineValue();
        options.audit = true;
        break;

      // Crypto-agility manifest controls (see `crypto-agility emit`).
      case "--crypto-agility":
        rejectInlineValue();
        emitManifest = true;
        break;
      case "--attestation":
        options.attestation = takeValue();
        break;
      case "--hybrid-kex":
        rejectInlineValue();
        options.hybridKexInUse = true;
        break;
      case "--no-hybrid-kex":
        rejectInlineValue();
        options.hybridKexInUse = false;
        break;

      default:
        if (flag.startsWith("-") && flag !== "-") {
          throw new ArgError(`unknown option "${flag}"`);
        }
        if (positional !== undefined) {
          throw new ArgError(
            `unexpected extra argument "${arg}" (path already set to "${positional}")`,
          );
        }
        positional = arg;
        break;
    }
  }

  if (positional !== undefined) options.path = positional;
  if (binding.size || agility === "verify") {
    const repository = binding.get("--repository");
    const commit = binding.get("--commit");
    const source = binding.get("--source");
    const profiles = binding.get("--profiles");
    const expiresAt = binding.get("--expires-at");
    if (agility === "verify") {
      if (!positional || !source || !repository || !commit)
        throw new ArgError("verify requires a manifest path, --source, --repository and --commit");
      return {
        kind: "crypto-agility-verify",
        file: positional,
        source,
        repository,
        commit,
        profiles,
        expiresAt,
      };
    }
    if (binding.get("--manifest-version") === "1" && binding.size === 1)
      return { kind: "crypto-agility-emit", options };
    if (
      binding.get("--manifest-version") !== "2" ||
      !repository ||
      !commit ||
      !expiresAt ||
      !profiles
    )
      throw new ArgError(
        "emit --manifest-version 2 requires --repository, --commit, --profiles and --expires-at",
      );
    if (
      source &&
      (positional !== undefined ||
        [...flags].some((f) => !binding.has(f) && !["--output", "-o", "--quiet"].includes(f)))
    )
      throw new ArgError("--source cannot be combined with a scan path or scan options");
    return {
      kind: "crypto-agility-emit-v2",
      options,
      repository,
      commit,
      source,
      profiles,
      expiresAt,
    };
  }
  // `--crypto-agility` turns the whole run into a manifest emit, taking it off the
  // findings-threshold exit path entirely (the emit always exits 0).
  if (emitManifest) return { kind: "crypto-agility-emit", options };
  return { kind: "run", options, explicit };
}

/** Validate/normalize a `--format` value. */
export function asFormat(value: string): QscanFormat {
  if ((FORMATS as readonly string[]).includes(value)) return value as QscanFormat;
  throw new ArgError(`invalid --format "${value}" (expected one of: ${FORMATS.join(", ")})`);
}

/** Validate/normalize a `--context` level. */
function asContextLevel(value: string): ContextLevel {
  if ((CONTEXT_LEVELS as readonly string[]).includes(value)) return value as ContextLevel;
  throw new ArgError(
    `invalid --context "${value}" (expected one of: ${CONTEXT_LEVELS.join(", ")})`,
  );
}

/** Validate/normalize a `--tier` value. */
function asTier(value: string): SecurityTier {
  if ((SECURITY_TIERS as readonly string[]).includes(value)) return value as SecurityTier;
  throw new ArgError(`invalid --tier "${value}" (expected one of: ${SECURITY_TIERS.join(", ")})`);
}

/** Validate a `--profile` value against the built-in standards regimes. */
function asProfile(value: string): string {
  const ids = standardsProfileIds();
  if (ids.includes(value)) return value;
  throw new ArgError(`invalid --profile "${value}" (expected one of: ${ids.join(", ")})`);
}

/** Validate/normalize a `--llm-provider` value. */
function asProvider(value: string): LlmProvider {
  if ((LLM_PROVIDERS as readonly string[]).includes(value)) return value as LlmProvider;
  throw new ArgError(
    `invalid --llm-provider "${value}" (expected one of: ${LLM_PROVIDERS.join(", ")})`,
  );
}

/** Validate/normalize a non-negative integer flag value. */
export function asInt(value: string, flag: string): number {
  if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
    throw new ArgError(`invalid ${flag} "${value}" (expected a non-negative integer)`);
  }
  return Number.parseInt(value, 10);
}

/** Validate/normalize a severity value. */
export function asSeverity(value: string): Severity {
  if ((SEVERITY_ORDER as readonly string[]).includes(value)) return value as Severity;
  throw new ArgError(`invalid severity "${value}" (expected one of: ${SEVERITY_ORDER.join(", ")})`);
}
