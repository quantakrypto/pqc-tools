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

This metric does not measure family accuracy, exact source locations or false positives. Matching by file can also associate a label with a different call of the same family. The [source binding tests](../../packages/core/test/source-bindings.test.ts) check call sites and negative cases independently. The overall `RECALL_FLOOR` is 0.95. The additional `PER_LANGUAGE_FLOOR` checks allow one missed occurrence beyond each language's measured baseline. Each new language needs a floor.

## Current measured results

**169 of 176 detections (96.0%)** include 11 unclassified matches. Seven expectations remain unmatched. The previous run detected 149 of 176 (84.7%). The [detector changes](../roadmap-features/05-detection.md) used the same fixtures, labels and scoring logic.

| Difficulty | Detected | Missed | Recall |
| --- | ---: | ---: | ---: |
| Canonical | 36 | 1 | 0.973 |
| Aliased | 18 | 1 | 0.947 |
| Uncommon | 46 | 0 | 1.000 |
| Config | 55 | 0 | 1.000 |
| Adversarial | 14 | 5 | 0.737 |

| Language | Detected | Missed | Recall |
| --- | ---: | ---: | ---: |
| C | 14 | 1 | 0.933 |
| C# | 18 | 0 | 1.000 |
| Go | 23 | 2 | 0.920 |
| Java | 25 | 2 | 0.926 |
| JavaScript | 22 | 0 | 1.000 |
| Python | 26 | 0 | 1.000 |
| Ruby | 23 | 2 | 0.920 |
| Rust | 18 | 0 | 1.000 |

## What the false negatives tell us

- C passes two possible key types through a shared helper. One generic detection leaves the second choice unmatched.
- Go builds SSH host key preferences with `append` and passes an unknown key to `ssh.ParsePrivateKey`. Neither operation establishes the presence of a specific SSH public key.
- Java constructs an RSA identifier through a mutable builder. In the other Java case, an EC generator and an ECDSA verifier are both detected. The generic generator remains classified as ECDH-capable, so only one of the two ECDSA labels matches.
- Ruby joins symbols from a runtime registry and dispatches through `const_get` or a generic key generator. The scanner does not evaluate those expressions.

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
