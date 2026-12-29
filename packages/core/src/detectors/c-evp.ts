import { sourceBindings } from "./source-bindings.js";

type KeyType = "X25519" | "X448" | "RSA" | "DH";

/**
 * Follow an EVP_PKEY_keygen context to the first argument of its constructor.
 * Resolve only simple aliases, conditional choices and one local int-parameter
 * wrapper. Unrelated constants and dynamic choices never type a generic call.
 */
export function evpKeygenTypes(content: string, isCode: (offset: number) => boolean) {
  const matches = new Map<number, KeyType[]>();
  if (
    !content.includes("EVP_PKEY_CTX_new_id") ||
    !/\bEVP_PKEY_(?:X25519|X448|RSA|DH)\b/.test(content)
  )
    return matches;
  const source = sourceBindings(content, isCode);
  if (!source) return matches;
  const { tokens, word, value, bind } = source;
  const macroEnds = new Map<number, number>();
  const wrappers = new Map<number, { param: string; name: string }>();
  const calls = new Map<string, number[]>();
  for (let i = 0; i < tokens.length; i++) {
    if (word(i) === "#" && (word(i + 1) === "define" || word(i + 1) === "undef")) {
      const start = i + 3;
      let end = start;
      while (
        end < tokens.length &&
        end - start < 32 &&
        !content.slice(tokens[end - 1].offset, tokens[end].offset).includes("\n")
      )
        end++;
      const simple = word(i + 1) === "define" && end > start && end - start < 32;
      bind(-1, word(i + 2), simple ? start : -1);
      if (simple) macroEnds.set(start, end);
    }
    if (word(i) !== "(" || !/^[a-zA-Z_]\w*$/.test(word(i - 1))) continue;
    const name = word(i - 1);
    const end = tokens[i].pair;
    if (word(end + 1) === "{") {
      const type = word(i + 1) === "const" ? i + 2 : i + 1;
      if (word(type) === "int" && end === type + 2 && /[a-zA-Z_]/.test(word(type + 1)))
        wrappers.set(end + 1, { name, param: word(type + 1) });
    } else if (word(i - 2) !== "." && word(i - 2) !== "->") {
      const args = calls.get(name) ?? [];
      args.push(i);
      calls.set(name, args);
    }
  }

  function until(start: number, separator: string) {
    for (let i = start; i < start + 32 && i < tokens.length; i++) {
      if (word(i) === separator) return i;
      if (word(i) === ";" || word(i) === "{" || word(i) === "}") break;
    }
    return -1;
  }

  // Every leaf must resolve. Cap work independently of the number of aliases,
  // call sites or conditional branches supplied by the source file.
  let budget = 0;
  function resolve(start: number, end: number, followWrapper: boolean): KeyType[] | undefined {
    if (++budget > 64 || start < 0 || end <= start || end - start > 32) return;
    while (word(start) === "(" && tokens[start].pair === end - 1) {
      start++;
      end--;
    }
    if (end - start !== 1) {
      // A flat ternary gives possible choices, never the runtime branch.
      const question = until(start, "?");
      if (question <= start || question >= end) return;
      const colon = until(question + 1, ":");
      if (colon <= question || colon >= end) return;
      const a = resolve(question + 1, colon, followWrapper);
      const b = resolve(colon + 1, end, followWrapper);
      return a && b ? [...new Set([...a, ...b])] : undefined;
    }
    const id = word(start);
    if (id === "EVP_PKEY_X25519") return ["X25519"];
    if (id === "EVP_PKEY_RSA") return ["RSA"];
    if (id === "EVP_PKEY_DH") return ["DH"];
    if (id === "EVP_PKEY_X448") return ["X448"];
    const assigned = value(start);
    if (assigned === -1) return;
    const param = wrappers.get(tokens[start].scope)?.param;
    if (assigned !== undefined && param !== id)
      return resolve(assigned, macroEnds.get(assigned) ?? until(assigned, ";"), followWrapper);
    if (assigned !== undefined && tokens[assigned]?.scope === tokens[start].scope) return;
    if (!followWrapper) return;
    const wrapper = wrappers.get(tokens[start].scope);
    if (!wrapper || wrapper.param !== id) return;
    const choices = new Set<KeyType>();
    for (const open of calls.get(wrapper.name) ?? []) {
      const found = resolve(open + 1, tokens[open].pair, false);
      if (!found) return;
      for (const keyType of found) choices.add(keyType);
    }
    return choices.size ? [...choices] : undefined;
  }
  for (let i = 0; i < tokens.length; i++) {
    if (word(i) !== "EVP_PKEY_keygen" || word(i + 1) !== "(" || word(i + 3) !== ",") continue;
    const ctx = value(i + 2);
    if (
      ctx === undefined ||
      ctx < 0 ||
      word(ctx) !== "EVP_PKEY_CTX_new_id" ||
      word(ctx + 1) !== "(" ||
      word(tokens[ctx + 1].pair + 1) !== ";"
    )
      continue;
    budget = 0;
    const keyTypes = resolve(ctx + 2, until(ctx + 2, ","), true);
    if (keyTypes) matches.set(tokens[i].offset, keyTypes);
  }
  return matches;
}
