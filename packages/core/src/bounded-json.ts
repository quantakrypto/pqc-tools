/**
 * Parse UTF-8 JSON without silently coalescing duplicate (including escaped)
 * member names. The preflight bounds nesting before invoking JSON.parse.
 * Defaults match the crypto-agility v2 consumer's local input limits.
 */
export function parseBoundedJson(raw: Uint8Array, maxBytes = 1_048_576, maxDepth = 16): unknown {
  if (!(raw instanceof Uint8Array) || raw.byteLength > maxBytes) {
    throw new Error(`JSON input must be bytes, at most ${maxBytes} bytes`);
  }
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(raw);
  const stack: Set<string>[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "{" || c === "[") {
      if (stack.length >= maxDepth) throw new Error(`JSON nesting exceeds ${maxDepth}`);
      stack.push(new Set());
    } else if (c === "}" || c === "]") {
      stack.pop();
    } else if (c === '"') {
      const start = i;
      while (++i < text.length && text[i] !== '"') {
        if (text[i] === "\\") i++;
      }
      const end = i + 1;
      while (/\s/.test(text[i + 1])) i++;
      const names = stack.at(-1);
      if (text[i + 1] === ":" && names) {
        const key = JSON.parse(text.slice(start, end)) as string;
        if (names.has(key)) throw new Error("duplicate JSON member");
        names.add(key);
      }
    }
  }
  return JSON.parse(text, (_key, value: unknown) => {
    if (typeof value === "number" && !Number.isFinite(value))
      throw new Error("non-finite JSON number");
    if (typeof value === "string" && /[\ud800-\udfff]/u.test(value))
      throw new Error("invalid Unicode scalar");
    return value;
  });
}
