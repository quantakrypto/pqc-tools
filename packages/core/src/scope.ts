import { hashContent, rulesetFingerprint } from "./cache.js";
import { pluginFingerprint } from "./trusted-detectors.js";
import { defaultRegistry } from "./registry.js";
import { DEFAULT_MAX_FILE_SIZE } from "./walk.js";
import type { ScanOptions, ScanScope } from "./types.js";

/** Stable across serial/parallel execution, cache use and filter order. */
export function scanScope(options: ScanOptions): ScanScope {
  const settings = hashContent(
    JSON.stringify({
      rules: rulesetFingerprint(options.detectors ?? defaultRegistry.all(), options.disabledRules, {
        source: options.source !== false,
        config: options.config !== false,
        deps: options.dependencies !== false,
      }),
      ...(options.detectorPlugins?.length
        ? { plugins: pluginFingerprint(options.detectorPlugins) }
        : {}),
      ...(options.detectorPacks?.length ? { detectorPacks: options.detectorPacks } : {}),
      include: [...new Set(options.include)].sort(),
      exclude: [...new Set(options.exclude)].sort(),
      noDefaultIgnores: options.noDefaultIgnores === true,
      maxFileSize: options.maxFileSize ?? DEFAULT_MAX_FILE_SIZE,
      scanMinified: options.scanMinified === true,
    }),
  );
  return {
    selection: options.files === undefined ? "full" : "files",
    settings,
    baseline: false,
    audit: false,
    auditIncomplete: false,
  };
}
