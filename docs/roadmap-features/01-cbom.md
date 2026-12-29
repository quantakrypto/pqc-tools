# Complete CycloneDX inventory

A repository that only mentioned ML-KEM and AES produced an empty CycloneDX document because the exporter iterated over findings. Run `qscan . --cbom` to see both the independently observed assets and the findings. The same exporter supplies the evidence report, MCP and crypto-agility summary.

## Reading the output

Each component carries `quantakrypto:posture`, `quantakrypto:quantumVulnerable`, `quantakrypto:harvestNowDecryptLater` and `quantakrypto:occurrenceCount` as string properties. A name observed in source does not establish runtime use or security strength. The exporter leaves those details unspecified for independently observed assets. It uses [CycloneDX 1.6 primitive names](https://cyclonedx.org/docs/1.6/json/) and preserves the more precise material, certificate and protocol classifications supplied by findings.

Finding locations take precedence over duplicate inventory examples. Independent assets keep their total counts and up to five example sites. Occurrences expose file and line with optional CWE identifiers. The exporter excludes source snippets. When importing other documents, the merger drops arbitrary occurrence context but retains upstream component metadata, so review third-party documents before sharing them.

Component references identify the asset across scans. The document serial changes when the asset list, counts or reported evidence changes and remains stable across timestamps. Merging repeated inputs avoids double-counting identical contributions. Overlapping samples cannot establish the exact number of unique sites across documents. For those, the merger keeps the larger declared count or the number of distinct observed locations, whichever is higher.

## Verification

On Node 24.24.0, `npm test -w @quantakrypto/core` passed 810 tests at implementation. The focused CBOM, crypto-agility, evidence, qScan and qProbe reporter run passed 78 tests. The package builds and scoped lint passed. An independent check validated generated inventory-only, mixed, embedded and merged documents against the [CycloneDX 1.6 JSON schema](https://cyclonedx.org/schema/bom-1.6.schema.json) with its SPDX and JSF references. No schema download is required to run the unit tests.

Regression cases cover a clean scan with six independent primitives, a private-key and signature sharing one family, capped examples, a source marker, duplicate merge inputs, changed counts and reordered scan results. The evidence report continues to attest its inventory and findings. It excludes the generated CBOM envelope from the attested body.
