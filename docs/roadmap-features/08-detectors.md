# 8. Custom detector plugins

Use `qscan src --detector-pack examples/detectors/company.json` for a local wrapper such as `legacySign(data)`. Repeat the flag to combine packs. In the GitHub Action, set `detector-pack` to one JSON file under the workspace. Only explicitly supplied files load. Packs add to the active detector set. They participate in the threshold, baseline, report, inline suppression and disabled rule paths.

For applications, use `parseDetectorPack(value)` before passing `detectorPacks: [pack]` to `scan` or `scanParallel`. Use `compileDetectorPacks([pack])` to inspect their catalog. For a full parser, register a [trusted callback](../../packages/core/README.md#registering-trusted-parser-plugins) in the host application. The [TypeScript example](../../examples/detectors/typescript.mjs) uses an abstract syntax tree to identify renamed exports and skip type-only references. Callbacks run in the host process with its privileges. No CLI flag or project file loads executable plugins.

```js
import { scan } from "@quantakrypto/core";
import { legacyExports } from "./examples/detectors/typescript.mjs";

const report = await scan({ root: "./src", detectorPlugins: [legacyExports] });
```

Bump the plugin's `revision` whenever the callback's behavior changes. This invalidates the cache and prevents a new parser from appearing to resolve old findings. Callback results supply validated rule IDs and source offsets. qScan derives the reported locations and omits matched text.

## Pack format

See [the executable example](../../examples/detectors/company.json). Version 1 requires a unique lowercase hyphenated detector ID, a scope of `source` or `config`, an array of lowercase extensions including their dots, and one or more rules. Each rule supplies a globally unique ID, title, message, category, severity, confidence, boolean `hndl`, `match` and `mode`. `algorithm`, `remediation` and `ignoreCase` are optional. Use stable identifiers for baselines. Avoid secrets in metadata because reports show it.

- `literal` looks for exact text. Metacharacters have their ordinary meaning.
- `token` checks ASCII identifier boundaries, including dollar signs.
- `call` additionally requires an opening parenthesis on the same line, with optional horizontal whitespace.
- `sequence` takes an array of tokens and can span multiple lines. It skips quoted examples.
- `ignoreCase` folds ASCII letters. Each rule returns the first match per starting line. The three string modes can match quoted examples.

## Multiline wrapper calls

Run `qscan src --detector-pack examples/detectors/wrappers.json` with the [complete wrapper pack](../../examples/detectors/wrappers.json). Its rule includes the following fields.

```json
{
  "mode": "sequence",
  "match": [
    "companyKeys",
    { "oneOf": [".", "?.", "::", "->"] },
    { "oneOf": ["legacySign", "signLegacy"] },
    "(",
    { "identifier": true },
    ")"
  ],
  "ignoreCase": true
}
```

This matches `companyKeys.legacySign(data)` and the following call. The finding starts at `companyKeys` and includes the final line number. Put an inline suppression on the starting line or a next-line suppression immediately before it.

```ts
companyKeys
  ?.signLegacy(
    /* payload */ documentBytes
  )
```

Each position consumes exactly one token. Whitespace, newlines and recognized comments separate tokens. C-style comments apply to unknown extensions. Quoted strings, including backticks, interrupt a match. The example excludes `otherKeys.legacySign(data)`, `companyKeys.legacySign(item.bytes)` and `companyKeys.legacySign("example")`. To match a call prefix irrespective of arguments, end the pattern at `"("`.

- Literal tokens can be ASCII identifiers, unsigned decimal digits or punctuation from `(){}[]<>,.:;?!+-*/%=&|~^@#`. The scanner treats `?.`, `::`, `->` and `=>` as single tokens.
- `{"identifier": true}` accepts one ASCII identifier beginning with a letter, underscore or dollar sign. Later characters may include digits. Each placeholder is independent.
- `oneOf` accepts two to eight distinct literal tokens. With `ignoreCase`, case variants of a single name count as duplicates.
- Patterns need 2–24 positions and at least one literal identifier or a choice consisting entirely of named identifiers. Each token has a 128-character limit. All literal alternatives together can use up to 1,024 characters per rule. A match can span up to 4,096 UTF-16 code units including comments and whitespace. Longer source spans and identifiers do not match.

The matcher uses a fixed bit mask for each token and tracks overlapping prefixes without expanding combinations. Its per-token work scales with the number of sequence rules. This is a lexical check. It cannot resolve receiver types, track aliases, balance expressions or distinguish every language's string and comment syntax. Validate a pack against examples from your own codebase.

TypeScript callers can narrow `DetectorPackRule` by checking `rule.mode === "sequence"` before processing the token array. All three original modes keep a string in `rule.match`.

## Audit

A function-only detector override previously replaced built-ins and forced serial scans. Data-only packs run in workers without importing code or evaluating user regular expressions. Custom matches omit snippets. A changed definition invalidates a cached scan even when its ID is stable. The loader rejects duplicate JSON keys, invalid metadata, rule collisions and unknown properties. Limits are 256 KiB per file, 16 packs, 32 extensions per pack, 64 rules total, 128 characters per string match and 4,096 findings per pack per file. Exceeding a pack or output limit fails the scan.

`packages/core/test/plugins.test.ts` checks workers, custom extensions, suppressions, case folding, cache changes, collisions and redaction. Sequence cases cover multiline coordinates, CRLF, quoted examples, overlapping prefixes, all 24 positions with eight choices each, malformed operators and budget boundaries. `packages/qscan/test/plugins.test.ts` checks the local loader and malformed inputs.
