# Recall benchmark for idiomatic source code

This benchmark measures how often the scanner surfaces an expected occurrence when calls use aliases, wrappers, uncommon libraries or constructed names. The companion [detection benchmark](detection-benchmark.md) measures precision and recall against a separate corpus tuned to the documented detection rules. Both run in the core test suite.

## The corpus

The [recall corpus](../../packages/core/test/benchmark/recall/) has **88 labeled files and 176 expected occurrences** across JavaScript, Python, Go, Java, C#, Rust, Ruby and C. The original authors wrote fixtures without consulting the detectors. [Ground truth](../../packages/core/test/benchmark/recall-labels.json) describes the intended family of each operation and assigns a difficulty category independently of the scanner. As detectors improve against known examples, this corpus serves as a regression check. A new repository can expose different blind spots.

## The metric

[The scorer](../../packages/core/test/recall.test.ts) matches expected and reported families within each file. It consumes each finding at most once, matching exact families before applying two allowances.

- A finding with an unknown algorithm, such as a generic public key or one-shot signature, can count as a detection. The scorecard reports this count separately.
- A secp256k1 expectation can match a generic ECDSA or ECDH finding.

```text
recall = detected / (detected + missed)
```

This metric does not measure family accuracy, exact source locations or false positives. Matching by file can also associate a label with a different call of the same family. The [source binding tests](../../packages/core/test/source-bindings.test.ts) check call sites and negative cases independently. The current corpus checks every labeled occurrence and limits unclassified matches to three. Each new language needs a floor.

## Current measured results

**176 of 176 expected occurrences detected.** Three matches rely on the existing unknown-family allowance. Two are JavaScript one-shot signature operations with externally supplied keys. The third is a truncated public key in a C header. Two EC operations use the existing family-level allowance for secp256k1. The scanner can trace signing intent without proving the curve. This is a fixed-corpus result. The previous runs found 149 and then 169 occurrences. Separate site and negative tests exercise cases the file-level score cannot distinguish.

| Difficulty | Detected | Missed | Recall |
| --- | ---: | ---: | ---: |
| Canonical | 37 | 0 | 1.000 |
| Aliased | 19 | 0 | 1.000 |
| Uncommon | 46 | 0 | 1.000 |
| Config | 55 | 0 | 1.000 |
| Adversarial | 19 | 0 | 1.000 |

| Language | Detected | Missed | Recall |
| --- | ---: | ---: | ---: |
| C | 15 | 0 | 1.000 |
| C# | 18 | 0 | 1.000 |
| Go | 25 | 0 | 1.000 |
| Java | 27 | 0 | 1.000 |
| JavaScript | 22 | 0 | 1.000 |
| Python | 26 | 0 | 1.000 |
| Ruby | 25 | 0 | 1.000 |
| Rust | 18 | 0 | 1.000 |

## Resolving the seven previous misses

- C tracks possible key types through a shared helper and preserves both X25519 and X448 as options.
- Go recognizes SSH host-key preferences built with `append` and key parsing by an imported SSH package. The key bytes still determine the signing algorithm.
- Java resolves bounded literal builder expressions and qualifies a possible EC signing purpose in a dedicated verifier. A mixed or unclear purpose retains conservative treatment.
- Ruby follows static joins from frozen name registries and bounded literal dispatch through supported OpenSSL factories.

After these changes, both original benchmarks passed before further classification refinements. The separate precision corpus has one corrected family annotation. Its Rust fixture explicitly imports `ed25519_dalek::{SigningKey}`, so the same `rust-signingkey-bare` occurrence now requires `EdDSA`. The recall corpus and both scoring algorithms are unchanged.

## Earlier improvements

Classical TLS configuration detection raised the initial score from 0.645 to 0.711. JWT identifiers, libsodium, Ruby gems, BouncyCastle classes and Go dependencies raised it to 0.813. The real-repository checks below added Go key parsing, JOSE key transport and SSH key exchange examples, bringing recall to 0.824. Aliased Node, Python and Rust imports raised it to 0.847 before the current improvements.

## Real-world validation

An earlier manual review of four repositories found cases missing from the original corpus. These are historical samples. The current detector changes were checked locally against both corpora.

| Repository | Sampled precision | What the review found |
| --- | --- | --- |
| gin | 7/7 | Test-only findings weighed too heavily in the readiness score |
| panva/jose | ~100% | Missing RSA-OAEP key transport |
| golang-jwt | ~90% | Missing X.509 and PEM parsing, with extra findings in error messages |
| paramiko | ~83% | Missing finite-field DH key exchange, with extra findings in docstrings and prose |

The review added `recall/go/x509_keyutils.go`, `recall/js/jose-rsa-oaep.ts` and `recall/python/ssh_kex_prefs.py`. The tuned corpus gained `negative/go-jwt-in-string.go`, `negative/ssh-doc-prose.rst` and `negative/python-docstring-crypto.py`. Earlier fixes for prose and docstrings removed 22 extra SSH findings from the paramiko sample, reducing the count from 113 to 91. Test and fixture weighting changed the gin sample's readiness score from 40 to 81.

## Reproducing

Run the benchmark from the repository root. Set `RECALL_DEBUG=1` to see the families detected in each file.

```bash
node --import tsx --test packages/core/test/recall.test.ts
RECALL_DEBUG=1 node --import tsx --test packages/core/test/recall.test.ts
```

## Updating

1. Add fixtures under `recall/<lang>/` and label the intended operations independently of the detector output in `recall-labels.json`.
2. Run the benchmark and inspect the scorecard and missed occurrences.
3. Update the measured numbers above.
4. Raise the regression floors when the measurements support a tighter threshold.
