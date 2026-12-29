/** Small lexical index for file-local C and Go options. Offsets always refer
 * to the original file. Unknown, ambiguous or oversized inputs stay unresolved.
 */
interface Token {
  text: string;
  offset: number;
  /** Enclosing brace, or -1 for file scope. */
  scope: number;
  /** Matching opening or closing delimiter, if paired. */
  pair: number;
}

export function sourceBindings(content: string, isCode: (offset: number) => boolean) {
  const tokens: Token[] = [];
  const opens: number[] = [];
  const values = new Map<string, number>();
  let scope = -1;
  const close: Record<string, string> = { ")": "(", "]": "[", "}": "{" };
  const word = (i: number) => tokens[i]?.text ?? "";
  function bind(scope: number, name: string, value: number) {
    const key = scope + ":" + name;
    values.set(key, values.has(key) ? -1 : value);
  }
  for (const part of content.matchAll(/\w+|:=|==|!=|->|\+\+|--|\S/g)) {
    const code = isCode(part.index);
    // Keep a literal as one opaque token. Dropping it entirely would make
    // tokens on either side look adjacent, e.g. two aliased import specs.
    if (!code && (!/["'\x60]/.test(part[0]) || !isCode(part.index - 1))) continue;
    const i = tokens.length;
    if (i >= 100_000 || opens.length > 128) return;
    const text = code ? part[0] : "<literal>";
    const token = { text, scope, offset: part.index, pair: -1 };
    tokens.push(token);
    if (text === "{" || text === "(" || text === "[") {
      opens.push(i);
      if (text === "{") scope = i;
    } else if (Object.hasOwn(close, text)) {
      const start = opens.pop();
      if (start === undefined || word(start) !== close[text]) return;
      token.pair = start;
      tokens[start].pair = i;
      if (text === "}") scope = tokens[start].scope;
    } else if (text === "=" || text === ":=") {
      // Support a Go var declaration with an explicit []string type.
      const nameAt =
        word(i - 1) === "string" && word(i - 2) === "]" && word(i - 3) === "[" ? i - 4 : i - 1;
      const name = word(nameAt);
      if (!/^[a-zA-Z_]\w*$/.test(name) || [".", "->"].includes(word(nameAt - 1))) continue;
      // A later assignment inside an if/loop may alter a surrounding
      // binding. Treat that value as ambiguous beyond the nested block.
      if (text === "=" && ["{", ";", ")"].includes(word(nameAt - 1))) {
        for (let outer = tokens[scope]?.scope; outer !== undefined; outer = tokens[outer]?.scope) {
          if (values.has(outer + ":" + name)) {
            bind(outer, name, -1);
            break;
          }
        }
      }
      bind(scope, name, i + 1);
    }
  }
  if (opens.length) return;

  /** Return the first token of a unique, earlier assignment in a visible scope. */
  function value(i: number): number | undefined {
    const name = word(i);
    for (let scope = tokens[i]?.scope; scope !== undefined; scope = tokens[scope]?.scope) {
      const entry = values.get(scope + ":" + name);
      if (entry !== undefined) return entry < i ? entry : -1;
    }
  }
  return { tokens, word, value, bind };
}
