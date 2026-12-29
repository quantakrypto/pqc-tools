/**
 * Config-toggle codemod: mechanical, unambiguous fixes for insecure TLS config.
 * Only edit unambiguous literal settings. The pipeline checks the result
 * against the detectors before offering it to the caller.
 *
 *  - `tls-legacy-version`  — bump a pinned TLS 1.0/1.1 to TLS 1.3.
 *  - `tls-reject-unauthorized` — turn certificate verification back on.
 */
import type { Finding } from "../types.js";
import type { Patch } from "../agent-types.js";
import type { Codemod } from "./registry.js";
import { commentSpans, stringSpans } from "../comments.js";

/** Node's legacy secureProtocol methods stop at TLS 1.2. Use a version
 * bound for 1.3 and leave conflicting or dynamic options for manual review. */
function updateOptions(literal: string): string {
  if (!/\b(?:secureProtocol|minVersion|maxVersion|rejectUnauthorized)\s*:/.test(literal))
    return literal;
  const bounds = literal.match(/\b(?:secureProtocol|minVersion|maxVersion)\b/g);
  if (bounds && (bounds.length > 1 || /\.\.\.|\[/.test(literal))) return literal;
  return literal
    .replace(
      /([,{]\s*(?:minVersion|maxVersion)\s*:\s*)(['"`])TLSv1(?:\.1)?\2(?=\s*[,}])/g,
      "$1$2TLSv1.3$2",
    )
    .replace(
      /([,{]\s*)secureProtocol(\s*:\s*)(['"`])TLSv1(?:_1)?_method\3(?=\s*[,}])/g,
      "$1minVersion$2$3TLSv1.3$3",
    )
    .replace(/([,{]\s*rejectUnauthorized\s*:\s*)false(?=\s*[,}])/g, "$1true");
}

export const configToggleCodemod: Codemod = {
  id: "config-toggle",
  applies(finding: Finding): boolean {
    return finding.ruleId === "tls-legacy-version" || finding.ruleId === "tls-reject-unauthorized";
  },
  apply(content: string, finding: Finding): Patch | null {
    // Normalize ALL insecure TLS config in one pass (not just this finding's
    // aspect), so a file with both issues is fully fixed by a single patch — the
    // pipeline dedupes patches by file, and a partial patch would drop a sibling.
    const ignored = [...commentSpans(content, "c"), ...stringSpans(content, "c")];
    const out = content.replace(/\{[^{}]*\}/g, (literal, offset: number) => {
      if (!/secureProtocol|minVersion|maxVersion|rejectUnauthorized/.test(literal)) return literal;
      if (ignored.some(([start, end]) => start <= offset && offset < end)) return literal;
      return updateOptions(literal);
    });
    if (out === content) return null;
    return {
      path: finding.location.file,
      newContent: out,
      ruleId: finding.ruleId,
      source: "codemod",
    };
  },
};
