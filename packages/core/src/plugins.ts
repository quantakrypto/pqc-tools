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

type SequencePart = string | { oneOf: string[] } | { identifier: true };
type MatchSpec =
  | { mode: "literal" | "token" | "call"; match: string }
  | { mode: "sequence"; match: SequencePart[] };

export type DetectorPackRule = Pick<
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
> &
  MatchSpec & { ignoreCase?: boolean };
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
const maxTokens = 24;
const maxTokenLength = 128;
const maxSpan = 4096;
const identifier = /^[A-Za-z_$][A-Za-z0-9_$]*$/;
const punctuation = new Set([..."(){}[]<>,.:;?!+-*/%=&|~^@#", "?.", "::", "->", "=>"]);

/** Each position consumes exactly one token. No expressions, repetition or recursion. */
function parseMatch(rule: Record<string, unknown>): MatchSpec {
  const mode = choice(rule.mode, ["literal", "token", "call", "sequence"], "mode");
  // Preserve key order for cached v1 packs using the original string modes.
  if (mode !== "sequence") return { match: text(rule.match, "match", 128), mode };
  const parts = rule.match;
  if (!Array.isArray(parts) || parts.length < 2 || parts.length > maxTokens)
    throw new Error("Expected 2 to 24 tokens in a detector sequence");
  let total = 0;
  let anchored = false;
  function literal(value: unknown): string {
    const token = text(value, "sequence token", maxTokenLength);
    if (!identifier.test(token) && !/^\d+$/.test(token) && !punctuation.has(token))
      throw new Error("Expected a single identifier, number or punctuation token");
    total += token.length;
    if (total > 1024) throw new Error("Detector sequence exceeds 1024 literal characters");
    return token;
  }
  const match = Array.from(parts, (value: unknown): SequencePart => {
    if (typeof value === "string") {
      const token = literal(value);
      if (identifier.test(token)) anchored = true;
      return token;
    }
    const part = object(value, ["identifier", "oneOf"]);
    if (Object.keys(part).length !== 1) throw new Error("Expected one sequence operator");
    if (part.identifier === true) return { identifier: true };
    const choices = part.oneOf;
    if (!Array.isArray(choices) || choices.length < 2 || choices.length > 8)
      throw new Error("Expected 2 to 8 literal alternatives in oneOf");
    const oneOf = Array.from(choices, literal);
    if (new Set(rule.ignoreCase ? oneOf.map(fold) : oneOf).size !== oneOf.length)
      throw new Error("Duplicate sequence alternative");
    if (oneOf.every((token) => identifier.test(token))) anchored = true;
    return { oneOf };
  });
  if (!anchored)
    throw new Error("Detector sequence needs a named identifier or named alternatives");
  return { match, mode };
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
    ...parseMatch(rule),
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
function matches(
  line: string,
  needle: string,
  mode: Exclude<MatchSpec["mode"], "sequence">,
  from = 0,
): number {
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

/** Each bit is a position in a fixed-width pattern. Alternatives share the same bit. */
function compileSequence(parts: SequencePart[], ignoreCase: boolean, meta: RuleMeta) {
  const masks = new Map<string, number>();
  let identifiers = 0;
  for (const [index, part] of parts.entries()) {
    const bit = 1 << index;
    if (typeof part !== "string" && "identifier" in part) {
      identifiers |= bit;
      continue;
    }
    for (const value of typeof part === "string" ? [part] : part.oneOf) {
      const token = ignoreCase ? fold(value) : value;
      masks.set(token, (masks.get(token) ?? 0) | bit);
    }
  }
  return {
    meta,
    ignoreCase,
    masks,
    identifiers,
    length: parts.length,
    accept: 1 << (parts.length - 1),
  };
}

type Sequence = ReturnType<typeof compileSequence>;
type Site = { offset: number; line: number; column: number };

/** Quoted examples interrupt a sequence. Single quotes also delimit long strings
 * in JS and Python, unlike the short character literals in Rust. */
function quotedEnd(content: string, start: number, raw: boolean): number {
  const quote = content[start];
  const delimiter = content.startsWith(quote.repeat(3), start) ? quote.repeat(3) : quote;
  let i = start + delimiter.length;
  while (i < content.length) {
    if (content.startsWith(delimiter, i)) return i + delimiter.length;
    if (!raw && content[i] === "\\") i++;
    i++;
  }
  return i;
}

/** Shift-And over one shared token stream. State and locations are local to this
 * file. A token takes one mask update per rule, even for overlapping prefixes. */
function findSequences(
  rules: Sequence[],
  file: string,
  content: string,
  comments: [number, number][],
  emit: (meta: RuleMeta, line: number, column: number, endLine: number) => void,
) {
  const window: Site[] = [];
  const states = new Uint32Array(rules.length);
  const reported = new Uint32Array(rules.length);
  const insensitive = rules.some((r) => r.ignoreCase);
  const go = /\.go$/i.test(file);
  const rust = /\.rs$/i.test(file);
  const lexer = /[\p{ID_Continue}$]+|\?\.|::|->|=>|\S/gu;
  let line = 1;
  let start = 0;
  let nextBreak = content.indexOf("\n");
  let comment = 0;
  let slot = 0;
  let token;
  while ((token = lexer.exec(content)) !== null) {
    const offset = token.index;
    while (comment < comments.length && comments[comment][0] < offset) comment++;
    if (comments[comment]?.[0] === offset) {
      // Comments separate tokens just like whitespace. They never supply tokens.
      lexer.lastIndex = comments[comment++][1];
      continue;
    }
    const value = token[0];
    if (value === '"' || value === "'" || value === "`") {
      // A Rust lifetime starts with an apostrophe and has no closing quote.
      const lifetime =
        rust &&
        value === "'" &&
        /[A-Za-z_]/.test(content[offset + 1] ?? "") &&
        content[offset + 2] !== "'";
      if (!lifetime) lexer.lastIndex = quotedEnd(content, offset, go && value === "`");
      states.fill(0);
      continue;
    }
    if (value.length > maxTokenLength) {
      states.fill(0);
      continue;
    }
    while (nextBreak !== -1 && nextBreak < offset) {
      line++;
      start = nextBreak + 1;
      nextBreak = content.indexOf("\n", start);
    }
    window[slot] = { offset, line, column: offset - start + 1 };
    slot = (slot + 1) % maxTokens;
    const lower = insensitive ? fold(value) : value;
    const named = identifier.test(value);
    for (let i = 0; i < rules.length; i++) {
      const rule = rules[i];
      const mask =
        (rule.masks.get(rule.ignoreCase ? lower : value) ?? 0) | (named ? rule.identifiers : 0);
      states[i] = ((states[i] << 1) | 1) & mask;
      if (!(states[i] & rule.accept)) continue;
      const first = window[(slot + maxTokens - rule.length) % maxTokens];
      if (first.line === reported[i] || lexer.lastIndex - first.offset > maxSpan) continue;
      reported[i] = first.line;
      emit(rule.meta, first.line, first.column, line);
    }
  }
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
    const sequences: Sequence[] = [];
    const compiled: {
      needle: string;
      mode: Exclude<MatchSpec["mode"], "sequence">;
      ignoreCase?: boolean;
      meta: RuleMeta;
    }[] = [];
    const catalog = pack.rules.map(({ match, mode, ignoreCase, ...meta }) => {
      if (rules.has(meta.id)) throw new Error(`Duplicate rule id ${meta.id}`);
      rules.add(meta.id);
      if (++total > maxRules) throw new Error("At most 64 custom rules may be loaded");
      const fields = { ...meta, sensitive: true };
      if (mode === "sequence") sequences.push(compileSequence(match, !!ignoreCase, fields));
      else
        compiled.push({ needle: ignoreCase ? fold(match) : match, mode, ignoreCase, meta: fields });
      return fields;
    });
    const insensitive = compiled.some((r) => r.ignoreCase);
    return {
      id: pack.id,
      scope: pack.scope,
      description: `Custom detector ${pack.id}`,
      rules: catalog,
      appliesTo(file) {
        return pack.extensions.some((ext) => file.toLowerCase().endsWith(ext));
      },
      detect({ file, content }) {
        const findings: Finding[] = [];
        const style = commentStyleForFile(file);
        const spans = style ? commentSpans(content, style, /\.go$/i.test(file)) : [];
        function emit(meta: RuleMeta, line: number, column: number, endLine = line) {
          if (findings.length >= 4096)
            throw new Error("Custom detector exceeded 4096 matches per file");
          const { id: ruleId, ...fields } = meta;
          findings.push({
            ruleId,
            ...fields,
            location: { file, line, column, ...(endLine !== line ? { endLine } : {}) },
          });
        }
        if (sequences.length) {
          findSequences(sequences, file, content, style ? spans : commentSpans(content, "c"), emit);
        }
        if (compiled.length) {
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
              emit(rule.meta, number, index + 1);
            }
          }
        }
        if (sequences.length)
          findings.sort(
            (a, b) =>
              a.location.line - b.location.line ||
              (a.location.column ?? 1) - (b.location.column ?? 1),
          );
        return findings;
      },
    };
  });
}
