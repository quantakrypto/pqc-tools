/** Trusted host callbacks. There is deliberately no dynamic module loader. */
import { hashContent } from "./cache.js";
import { findingFromRule } from "./detect-utils.js";
import { parsePluginHeader, parsePluginRule, pluginCatalog } from "./plugins.js";
import type { Detector, DetectorInput, DetectorScope, Finding, RuleMeta } from "./types.js";

export type DetectorPluginRule = Pick<
  RuleMeta,
  | "id"
  | "title"
  | "message"
  | "category"
  | "confidence"
  | "severity"
  | "hndl"
  | "algorithm"
  | "remediation"
>;

export interface DetectorPluginMatch {
  ruleId: string;
  /** Zero-based UTF-16 offset into the original input. */
  index: number;
  /** Positive UTF-16 span length. Defaults to one code unit. */
  matchLength?: number;
}

/** An additive, synchronous analyzer registered directly by a trusted application. */
export interface DetectorPlugin {
  id: string;
  /** Change this when parser code, settings or external data change. */
  revision: string;
  scope: DetectorScope;
  extensions: readonly string[];
  rules: readonly DetectorPluginRule[];
  /** Return only positions and declared rule IDs. The scanner supplies the path and metadata. */
  find(input: Readonly<DetectorInput>): Iterable<DetectorPluginMatch>;
}

export function pluginFingerprint(plugins: readonly DetectorPlugin[]): string {
  return hashContent(
    JSON.stringify(
      plugins.map(({ id, revision, scope, extensions, rules }) => ({
        id,
        revision,
        scope,
        extensions,
        rules,
      })),
    ),
  );
}

export function compileTrustedDetectors(
  plugins: readonly DetectorPlugin[],
  other: readonly Detector[],
): Detector[] {
  if (!plugins.length) return [];
  const { ids, rules } = pluginCatalog(other);
  return plugins.map((plugin) => {
    const { id, extensions, scope } = parsePluginHeader(plugin);
    if (ids.has(id)) throw new Error(`Duplicate detector id ${id}`);
    ids.add(id);
    if (
      typeof plugin.find !== "function" ||
      typeof plugin.revision !== "string" ||
      !/^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/.test(plugin.revision)
    )
      throw new Error(`Invalid detector callback or revision for ${id}`);
    const metadata = new Map<string, RuleMeta>();
    for (const entry of plugin.rules) {
      const rule = parsePluginRule(entry);
      if (rules.has(rule.id)) throw new Error(`Duplicate rule id ${rule.id}`);
      rules.add(rule.id);
      metadata.set(rule.id, { ...rule, sensitive: true });
    }
    return {
      id,
      scope,
      description: `Host detector ${id}`,
      rules: [...metadata.values()],
      appliesTo(file) {
        return extensions.some((ext) => file.toLowerCase().endsWith(ext));
      },
      detect({ file, content }) {
        const findings: Finding[] = [];
        for (const { ruleId, index, matchLength = 1 } of plugin.find({ file, content })) {
          const rule = metadata.get(ruleId);
          if (!rule) throw new Error(`Detector ${id} returned an undeclared rule`);
          if (
            !Number.isSafeInteger(index) ||
            index < 0 ||
            !Number.isSafeInteger(matchLength) ||
            matchLength < 1 ||
            index + matchLength > content.length
          )
            throw new Error(`Invalid match bounds from detector ${id}`);
          if (findings.length >= 4096)
            throw new Error(`Detector ${id} exceeded 4096 matches per file`);
          const finding = findingFromRule(rule, { file, content, index, matchLength });
          // Omit the matched text before it reaches results, baselines or disk caches.
          delete finding.location.snippet;
          findings.push(finding);
        }
        return findings;
      },
    };
  });
}
