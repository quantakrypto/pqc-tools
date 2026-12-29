# 8. Custom detector plugins

Use `qscan src --detector-pack examples/detectors/company.json` for a local wrapper such as `legacySign(data)`. Repeat the flag to combine packs. In the GitHub Action, set `detector-pack` to one JSON file under the workspace. Only explicitly supplied files load. Packs add to the active detector set. They participate in the threshold, baseline, report, inline suppression and disabled rule paths.

For applications, use `parseDetectorPack(value)` before passing `detectorPacks: [pack]` to `scan` or `scanParallel`. Use `compileDetectorPacks([pack])` to inspect their catalog. The existing `detectors` API accepts trusted in-process detector functions when a project needs a parser.

## Pack format

See [the executable example](../../examples/detectors/company.json). Version 1 requires a unique lowercase hyphenated detector ID, a scope of `source` or `config`, an array of lowercase extensions including their dots, and one or more rules. Each rule supplies a globally unique ID, title, message, category, severity, confidence, boolean `hndl`, `match` text and mode. `algorithm`, `remediation` and `ignoreCase` are optional. Use stable identifiers for baselines. Avoid secrets in metadata because reports show it.

- `literal` looks for exact text. Metacharacters have their ordinary meaning.
- `token` checks ASCII identifier boundaries, including dollar signs.
- `call` additionally requires an opening parenthesis on the same line, with optional horizontal whitespace.
- `ignoreCase` folds ASCII letters. Each rule returns the first match per line. Lexical matches can include quoted examples. Use narrow patterns and test them on representative negative fixtures.

## Audit

A function-only detector override previously replaced built-ins and forced serial scans. Data-only packs run in workers without importing code or evaluating user regular expressions. Custom matches omit snippets. A changed definition invalidates a cached scan even when its ID is stable. The loader rejects duplicate JSON keys, invalid metadata, rule collisions and unknown properties. Limits are 256 KiB per file, 16 packs, 32 extensions per pack, 64 rules total, 128 characters per match and 4,096 matches per pack per file. Exceeding a limit fails the scan.

`packages/core/test/plugins.test.ts` checks workers, custom extensions, suppressions, case folding, cache changes, collisions and redaction. `packages/qscan/test/plugins.test.ts` checks the local loader and malformed inputs.
