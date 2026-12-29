# Parameter sets in the inventory

An application that mentioned ML-KEM-768 and ML-KEM-1024 used to report one ML-KEM row. The scanner now retains a separate row per observed parameter set while keeping the existing `algorithm` family labels. Consumers comparing reports should include the optional `parameterSet` field in their comparison key. Family summaries sum the rows.

## Examples

| Source names | Algorithm | Parameter set |
| --- | --- | --- |
| `ML-KEM-768`, `ml_kem_768`, `MLKEM768` | ML-KEM | `768` |
| `ML-DSA-65`, `ml_dsa65` | ML-DSA | `65` |
| `slh_dsa_sha2_128s` | SLH-DSA | `SHA2-128s` |
| `X25519-ML-KEM-768` | X25519MLKEM768 (hybrid) | `X25519MLKEM768` |
| `AES_256` | AES-256 | `256` |
| `pqc_kyber` | Kyber (pre-standard) | absent |

The [CycloneDX 1.6 JSON reference](https://cyclonedx.org/docs/1.6/json/) defines `algorithmProperties.parameterSetIdentifier`. Each distinct observed parameter set has its own component reference. Exact aliases share counts, locations and one reference. A hybrid group consumes its entire name, so a hyphenated group does not produce a second bare KEM component.

## Verification and limits

On Node 24.24.0, 119 focused tests passed across the inventory, workers, reports, CLI and Action payload. Tests cover all 18 ML-KEM, ML-DSA and SLH-DSA parameter names in three spellings, mixed variants across worker chunks, pre-standard names, malformed sets, JSON, evidence, the v1 family summary and CBOM merging. The affected TypeScript builds and scoped lint passed. Four generated documents passed independent CycloneDX 1.6 schema validation.

The scanner records explicit names. It cannot infer a parameter chosen at runtime from a variable, prove a library was invoked or infer compliance from the name. Older reports without the field remain readable. The family summary intentionally omits parameter details, so use `qscan . --format json` or `qscan . --cbom` to review a parameter migration.
