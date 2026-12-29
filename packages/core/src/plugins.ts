/** Portable detector plugins. Packs are inert data, never imported JavaScript. */
import type { Detector, DetectorScope, Finding, RuleMeta } from "./types.js";
import { defaultRegistry } from "./registry.js";
import {
  commentSpans,
  commentStyleForFile,
  offsetInSpans,
  pythonDocstringSpans,
} from "./comments.js";
import { DEP_VULNERABLE_RULE } from "./dependencies.js";

export interface DetectorPackRule extends Pick<
  RuleMeta,
  | "id"
  | "title"
  | "message"
  | "severity"
  | "confidence"
  | "category"
  | "algorithm"
  | "hndl"
  | "remediation"
> {
  match: string;
  mode: "literal" | "token" | "call";
  ignoreCase?: boolean;
}
export interface DetectorPack {
  version: 1;
  id: string;
  extensions: string[];
  scope: DetectorScope;
  rules: DetectorPackRule[];
}

const maxRules = 64;
const idPattern = /^[a-z][a-z0-9-]{0,79}$/;
function object(value: unknown, allowed: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    throw new Error("Expected a detector pack object");
  for (const key of Object.keys(value))
    if (!allowed.includes(key)) throw new Error("Unknown detector pack property");
  return value as Record<string, unknown>;
}
function text(value: unknown, field: string, limit = 300): string {
  if (
    typeof value !== "string" ||
    !value.trim() ||
    value.length > limit ||
    /[\p{Cc}\p{Cf}]/u.test(value)
  )
    throw new Error(`Invalid detector pack ${field}`);
  return value;
}
function id(value: unknown): string {
  if (typeof value !== "string" || !idPattern.test(value))
    throw new Error("Invalid detector pack id");
  return value;
}
function choice<T extends string>(value: unknown, values: readonly T[], field: string): T {
  if (!values.includes(value as T)) throw new Error(`Invalid detector pack ${field}`);
  return value as T;
}
const metadataFields = [
  "id",
  "title",
  "message",
  "severity",
  "category",
  "confidence",
  "algorithm",
  "hndl",
  "remediation",
];
export function parsePluginRule(value: unknown): RuleMeta {
  const rule = object(value, metadataFields);
  return parseMetadata(rule);
}
function parseMetadata(rule: Record<string, unknown>): RuleMeta {
  if (typeof rule.hndl !== "boolean") throw new Error("Expected boolean hndl");
  return {
    id: id(rule.id),
    title: text(rule.title, "title", 120),
    message: text(rule.message, "message"),
    category: choice(
      rule.category,
      ["kem", "key-exchange", "signature", "tls", "certificate", "dependency", "hash", "rng"],
      "category",
    ),
    severity: choice(rule.severity, ["critical", "high", "medium", "low", "info"], "severity"),
    confidence: choice(rule.confidence, ["high", "medium", "low"], "confidence"),
    hndl: rule.hndl,
    ...(rule.algorithm !== undefined
      ? {
          algorithm: choice(
            rule.algorithm,
            [
              "RSA",
              "ECDH",
              "ECDSA",
              "EdDSA",
              "DH",
              "DSA",
              "X25519",
              "X448",
              "ECIES",
              "unknown",
            ] as const,
            "algorithm",
          ),
        }
      : {}),
    ...(rule.remediation !== undefined
      ? { remediation: text(rule.remediation, "remediation") }
      : {}),
  };
}
function parseRule(value: unknown): DetectorPackRule {
  const rule = object(value, [...metadataFields, "match", "mode", "ignoreCase"]);
  if (rule.ignoreCase !== undefined && typeof rule.ignoreCase !== "boolean")
    throw new Error("Expected boolean ignoreCase");
  return {
    ...parseMetadata(rule),
    match: text(rule.match, "match", 128),
    mode: choice(rule.mode, ["literal", "token", "call"], "mode"),
    ignoreCase: rule.ignoreCase === true,
  };
}

export function parsePluginHeader(pack: {
  id?: unknown;
  scope?: unknown;
  extensions?: unknown;
  rules?: unknown;
}): Pick<DetectorPack, "id" | "extensions" | "scope"> {
  if (!Array.isArray(pack.extensions) || !pack.extensions.length || pack.extensions.length > 32)
    throw new Error("Expected 1 to 32 detector pack extensions");
  if (!Array.isArray(pack.rules) || !pack.rules.length || pack.rules.length > maxRules)
    throw new Error("Expected 1 to 64 detector pack rules");
  const extensions = pack.extensions.map((ext: unknown) => {
    if (typeof ext !== "string" || !/^\.[a-z0-9][a-z0-9._-]{0,30}$/.test(ext))
      throw new Error("Invalid detector pack extension");
    return ext;
  });
  return {
    id: id(pack.id),
    scope: choice(pack.scope, ["source", "config"], "scope"),
    extensions,
  };
}

/** Validate unknown JSON, projecting it onto a stable, structured-cloneable shape. */
export function parseDetectorPack(value: unknown): DetectorPack {
  const pack = object(value, ["version", "id", "scope", "extensions", "rules"]);
  if (pack.version !== 1) throw new Error("Unsupported detector pack version");
  const header = parsePluginHeader(pack);
  const rules = (pack.rules as unknown[]).map(parseRule);
  if (new Set(rules.map((rule) => rule.id)).size !== rules.length)
    throw new Error("Duplicate detector pack rule id");
  return {
    version: 1,
    ...header,
    rules,
  };
}

function fold(s: string): string {
  return s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}
function matches(line: string, needle: string, mode: DetectorPackRule["mode"], from = 0): number {
  while (from < line.length) {
    const index = line.indexOf(needle, from);
    if (index < 0 || mode === "literal") return index;
    from = index + 1;
    let end = index + needle.length;
    if (/[\w$]/.test(line[index - 1] ?? "") || /[\w$]/.test(line[end] ?? "")) continue;
    if (mode === "token") return index;
    while (line[end] === " " || line[end] === "\t") end++;
    if (line[end] === "(") return index;
  }
  return -1;
}

export function pluginCatalog(other: readonly Detector[]) {
  const existing = [...defaultRegistry.all(), ...other];
  const ids = new Set(existing.map((d) => d.id));
  const rules = new Set([
    DEP_VULNERABLE_RULE.id,
    // Reserve the optional audit catalog without loading its command adapters.
    // A catalog test verifies these reservations against the actual rules.
    "dep-advisory",
    "provenance-repo-missing",
    "provenance-repo-unresolved",
    ...existing.flatMap((d) => d.rules?.map((r) => r.id) ?? []),
  ]);
  return { ids, rules };
}

/** Compile additive packs, rejecting all catalog collisions before any file is scanned. */
export function compileDetectorPacks(
  packs: readonly DetectorPack[],
  other: readonly Detector[] = [],
): Detector[] {
  if (!packs.length) return [];
  if (packs.length > 16) throw new Error("At most 16 detector packs may be loaded");
  const { ids, rules } = pluginCatalog(other);
  let total = 0;
  return packs.map((input) => {
    const pack = parseDetectorPack(input);
    if (ids.has(pack.id)) throw new Error(`Duplicate detector id ${pack.id}`);
    ids.add(pack.id);
    const compiled = pack.rules.map(({ match, mode, ignoreCase, ...meta }) => {
      if (rules.has(meta.id)) throw new Error(`Duplicate rule id ${meta.id}`);
      rules.add(meta.id);
      if (++total > maxRules) throw new Error("At most 64 custom rules may be loaded");
      return {
        needle: ignoreCase ? fold(match) : match,
        mode,
        ignoreCase,
        meta: { ...meta, sensitive: true },
      };
    });
    const insensitive = compiled.some((r) => r.ignoreCase);
    return {
      id: pack.id,
      scope: pack.scope,
      description: `Custom detector ${pack.id}`,
      rules: compiled.map((rule) => rule.meta),
      appliesTo(file) {
        return pack.extensions.some((ext) => file.toLowerCase().endsWith(ext));
      },
      detect({ file, content }) {
        const findings: Finding[] = [];
        const style = commentStyleForFile(file);
        const spans = style ? commentSpans(content, style, /\.go$/i.test(file)) : [];
        const docs = style === "hash" ? pythonDocstringSpans(content) : [];
        let start = 0;
        let number = 0;
        for (const line of content.split("\n")) {
          number++;
          const offset = start;
          start += line.length + 1;
          const lower = insensitive ? fold(line) : line;
          for (const rule of compiled) {
            const input = rule.ignoreCase ? lower : line;
            let index = matches(input, rule.needle, rule.mode);
            while (
              index >= 0 &&
              (offsetInSpans(spans, offset + index) || offsetInSpans(docs, offset + index))
            ) {
              index = matches(input, rule.needle, rule.mode, index + 1);
            }
            if (index === -1) continue;
            if (findings.length >= 4096)
              throw new Error("Custom detector exceeded 4096 matches per file");
            const { id: ruleId, ...fields } = rule.meta;
            findings.push({
              ruleId,
              ...fields,
              location: { file, line: number, column: index + 1 },
            });
          }
        }
        return findings;
      },
    };
  });
}
