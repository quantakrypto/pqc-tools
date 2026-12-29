# Detection through imports and literal values

A renamed provider, a multiline call or a constant passed to a Java factory can hide a recognizable operation. The source detectors now follow selected local names to those operations. Run `qscan . --json` as usual. A finding points at the use, preserving its line, column and any multiline span.

| Language | Additional evidence | Checks that limit noise |
| --- | --- | --- |
| Go | Standard library aliases and dot imports, CIRCL X448 and Decred secp256k1 key generation | Exact module paths and method names, with ambiguous dot imports skipped |
| C# | Aliased .NET factories and providers, BouncyCastle ECDSA signers | Separate constructor and factory checks, including namespace and alias overrides |
| Java, Kotlin and Scala | Immutable string bindings, concatenated literals, simple Java conditionals, Kotlin literal selectors and named curve lookups | Skip conflicting bindings and unresolved expressions. Report distinct alternatives at medium confidence. ML-DSA and SLH-DSA stay out of the DSA rule. |
| Rust | Imported ring agreement keys and secp256k1 signing or verification | Require a matching import and operation for these forms |
| Ruby | Signing and verification on a directly assigned OpenSSL EC key | Reassignment invalidates the binding. Keys used for agreement retain the conservative classification. |
| JavaScript and TypeScript | Multiline Node signatures and renamed signature calls | Resolve aliases from `crypto` and `node:crypto` only, excluding type-only imports and unrelated object methods |
| C headers | PEM bodies across adjacent quoted lines | Require payload evidence after the marker |

The new binding checks ignore comments and quoted examples. Code that deliberately stores cryptographic material as a string remains eligible for the separate PEM detector.

## Measurements and checks

The unchanged [recall corpus](../validation/recall-benchmark.md) improved from 149 to 169 detections out of 176 expectations across 88 labeled files. Of the 169 detections, 11 lacked a precise family. The overall regression floor is now 95%. The separate tuned corpus matched all 159 expected findings with zero extras. Its 22 negative fixtures stayed clean. These measurements describe the two authored corpora. They do not estimate accuracy on an arbitrary repository.

On Node 24.24.0, the core suite passed 828 tests and 146 focused qScan, Action and MCP checks passed. The TypeScript builds and scoped lint passed. Compiled serial and parallel scans using three workers and 2 KiB chunks produced identical findings and inventories on both corpora. The focused tests include inactive aliases in comments and strings, unrelated imports, ambiguous providers, multiline locations, mixed-use keys and malformed inputs.

```sh
node --import tsx --test packages/core/test/{source-bindings,benchmark,recall}.test.ts
```

## Limits

The scanner does not run source code or build a cross-file symbol table. File-local bindings can miss shadowing, re-exports, dynamic dispatch and provider-specific names. Java and Kotlin literal expressions are bounded to 512 characters. A conditional reports possible choices and cannot establish which one ran. Generic EC key generation remains conservatively classified as agreement-capable when usage is unclear. The seven unmatched labels include such a Java family mismatch, dynamic Java and Ruby names, an indirect C option and two Go SSH uses.
