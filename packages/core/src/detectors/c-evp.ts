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

/** Infer EC signing use from a single local key or a private, single-use
 * factory. This follows the key itself, never a nearby curve or digest name.
 * Any other use (including passing it to another helper) could be agreement.
 */
export function evpEcSigning(content: string, isCode: (offset: number) => boolean) {
  if (!content.includes("EVP_PKEY_EC") || !content.includes("EVP_DigestSignInit")) return;
  const source = sourceBindings(content, isCode);
  if (!source) return;
  const { tokens, word, value } = source;
  const at = (i: number, ...words: string[]) => words.every((w, n) => word(i + n) === w);
  const body = (i: number) => {
    let scope = tokens[i].scope;
    while (scope >= 0 && tokens[scope].scope >= 0) scope = tokens[scope].scope;
    return word(scope - 1) === ")" ? scope : -1;
  };
  let gen = -1,
    init = -1;
  for (let i = 0; i < tokens.length; i++) {
    if (word(i) === "#" && /^(?:define|undef)$/.test(word(i + 1)) && word(i + 2).startsWith("EVP_"))
      return;
    if (word(i) === "EVP_PKEY_keygen") {
      if (gen >= 0) return;
      gen = i;
    }
    if (word(i) === "EVP_DigestSignInit") {
      if (init >= 0) return;
      init = i;
    }
    if (
      /^(?:SM2|NID_sm2|EVP_PKEY_(?:SM2|derive|HMAC|CMAC|new_mac_key)|ECDH_compute_key)$/i.test(
        word(i),
      )
    )
      return;
  }
  if (
    gen < 0 ||
    init <= gen ||
    !at(gen + 1, "(") ||
    !at(gen + 3, ",", "&") ||
    word(gen + 6) !== ")"
  )
    return;
  const ctx = value(gen + 2);
  if (
    ctx === undefined ||
    ctx < 0 ||
    !at(ctx, "EVP_PKEY_CTX_new_id", "(", "EVP_PKEY_EC", ",", "NULL", ")", ";")
  )
    return;
  if (!at(ctx - 4, "EVP_PKEY_CTX", "*", word(gen + 2), "=")) return;

  // Require a plain fifth argument in DigestSignInit. Skip nested digest calls.
  if (!at(init + 1, "(") || !at(init + 3, ",", "NULL", ",")) return;
  const end = tokens[init + 1].pair;
  let comma = init + 6;
  while (comma < end && word(comma) !== ",") {
    comma = word(comma) === "(" ? tokens[comma].pair + 1 : comma + 1;
  }
  if (comma + 4 !== end || !at(comma, ",", "NULL", ",")) return;
  const output = gen + 5,
    input = end - 1;
  const producer = body(gen),
    consumer = body(init);
  if (producer < 0 || consumer < 0 || body(ctx) !== producer) return;
  // The context itself must stay local, with only ordinary EC setup calls
  // between construction and keygen. An indirect write could replace it.
  for (let i = ctx + 1; i < gen; i++) {
    if (word(i) !== word(gen + 2)) continue;
    if (at(i + 1, "==", "NULL") || at(i - 1, "!", word(i), ")")) continue;
    if (
      word(i - 1) === "(" &&
      /^EVP_PKEY_(?:keygen_init|paramgen_init|CTX_set_ec_paramgen_curve_nid|CTX_set_ec_param_enc)$/.test(
        word(i - 2),
      )
    )
      continue;
    return;
  }
  const start = value(output),
    load = value(input);
  if (start === undefined || load === undefined || start < 0 || load < 0) return;
  if (!at(start - 4, "EVP_PKEY", "*", word(output), "=", "NULL", ";") || body(start) !== producer)
    return;
  const allowed = new Set([start - 2, output, input]);
  if (producer === consumer) {
    if (start !== load || word(input) !== word(output)) return;
  } else {
    const name = tokens[producer - 1].pair - 1;
    if (!at(name - 3, "static", "EVP_PKEY", "*") || word(name) !== word(load)) return;
    if (
      !at(load - 4, "EVP_PKEY", "*", word(input), "=", word(name), "(") ||
      word(tokens[load + 1].pair + 1) !== ";" ||
      body(load) !== consumer
    )
      return;
    allowed.add(load - 2);
    // A second caller or indirect reference makes the key's purpose ambiguous.
    if (tokens.some((t, i) => t.text === word(name) && i !== name && i !== load)) return;
    let returned = false;
    for (let i = producer + 1; i < tokens[producer].pair; i++) {
      if (word(i) !== "return" || at(i + 1, "NULL", ";")) continue;
      if (returned || i < gen || !at(i + 1, word(output), ";") || value(i + 1) !== start) return;
      allowed.add(i + 1);
      returned = true;
    }
    if (!returned) return;
  }

  // Every reference must be accounted for. Reject aliases, reassignment,
  // shadows, competing purposes and ambiguous conditional compilation.
  for (const [scope, key] of [
    [producer, word(output)],
    [consumer, word(input)],
  ] as const) {
    for (let i = scope + 1; i < tokens[scope].pair; i++) {
      if (word(i) === "#") return;
      if (word(i) !== key || allowed.has(i)) continue;
      if (at(i + 1, "==", "NULL") || at(i - 1, "!", key, ")")) continue;
      if (scope === consumer && i > end && at(i - 2, "EVP_PKEY_free", "(", key, ")")) continue;
      return;
    }
  }
  const offsets = new Set([tokens[gen].offset, tokens[init].offset]);
  // Only carry the inference into a directly chained one-shot call.
  if (at(end + 1, "&", "&") || word(end + 1) === ";") {
    const next = end + (word(end + 1) === ";" ? 2 : 3);
    if (at(next, "EVP_DigestSign", "(", word(init + 2), ",")) offsets.add(tokens[next].offset);
  }
  return offsets;
}
