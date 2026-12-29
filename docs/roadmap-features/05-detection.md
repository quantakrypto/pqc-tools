# Detection through imports and literal values

A renamed provider, a multiline call or a constant passed to a Java factory can hide a recognizable operation. The source detectors now follow selected local names to those operations. Run `qscan . --format json` as usual. A finding points at the use, preserving its line, column and any multiline span.

| Language | Additional evidence | Checks that limit noise |
| --- | --- | --- |
| C | OpenSSL key types passed through local assignments, conditionals and a single integer-argument helper | Follow the context at the call. Keep dynamic and reassigned values unknown. |
| Go | SSH signer loading, host-key lists, explicit X.509 key formats, standard library aliases and dot imports, CIRCL X448 and Decred secp256k1 key generation | Exact module paths and method names, with ambiguous dot imports skipped |
| C# | Aliased .NET factories and providers, BouncyCastle ECDSA signers | Separate constructor and factory checks, including namespace and alias overrides |
| Java, Kotlin and Scala | Immutable string bindings, concatenated literals, simple Java conditionals, Kotlin literal selectors and named curve lookups | Skip conflicting bindings and unresolved expressions. Report distinct alternatives at medium confidence. ML-DSA and SLH-DSA stay out of the DSA rule. |
| Rust | Imported signing types, ring agreement keys and secp256k1 signing or verification | Require a matching import and operation for these forms |
| Ruby | Signing and verification on a directly assigned OpenSSL EC key | Reassignment invalidates the binding. Keys used for agreement retain the conservative classification. |
| JavaScript and TypeScript | Multiline Node signatures and renamed signature calls | Resolve aliases from `crypto` and `node:crypto` only, excluding type-only imports and unrelated object methods |
| Public keys | Plain, escaped and adjacent C string PEM blocks | Require a matching footer and a complete public key before assigning a family |

The new binding checks ignore comments and quoted examples. Code that deliberately stores cryptographic material as a string remains eligible for the separate PEM detector.

## Public key evidence

qScan passes bounded public-key data to the [Node public key parser](https://nodejs.org/api/crypto.html#cryptocreatepublickeykey) and checks that the result can be exported to the same bytes. It recognizes unambiguous RSA, DSA, EdDSA, DH, X25519 and X448 keys. A generic EC public key alone cannot distinguish signing from key agreement. Incomplete or unsupported keys keep a generic finding. No private key parser is used for this classification.

Runtime-recognized ML-KEM, ML-DSA and SLH-DSA public keys enter the inventory with their parameter sets. Use Node 24.8 or newer with native support for all three families. Older runtimes can still recognize parameter names in source. The scan settings fingerprint includes Node and OpenSSL version information to keep parser differences out of confirmed historical changes.

## Measurements and checks

The original [recall corpus](../validation/recall-benchmark.md) rose from 149 to 169 and then 176 detections out of 176 expected occurrences. These are file-level matches. Three expectations are covered by unclassified findings. Two use keys supplied by external files, and one contains a truncated public key. The seven earlier misses were resolved before refining the separate Rust precision fixture's algorithm expectation from unknown to EdDSA for its explicit `ed25519_dalek::{SigningKey}` import. Neither scorer nor recall labels changed how matches are counted.

The focused tests cover exact sites, reassignments, mixed EC uses, inactive imports, shadowed names, mutable Ruby registries, comments, quoted examples and malformed input. A caller can supply an application-specific [parser plugin](08-detectors.md) when more precise source semantics are needed.

```sh
node --import tsx --test packages/core/test/{source-bindings,static-factory-names,c-go-options,c-evp-signing,rust-imports,pem-public,benchmark,recall}.test.ts
```

## Limits

Static analysis cannot determine every runtime key type or branch. For C, an EC key traced from generation to signing within a function or through one unambiguous local factory supports a medium-confidence ECDSA inference. This does not establish the curve. Go keeps a generic signer import unclassified. A Java EC generator receives a medium-confidence signing inference only within a small single-purpose class with an initialized ECDSA signature and no competing key-agreement evidence. Ruby follows limited literal expressions, including join operations on frozen name registries. These checks never run application code.
