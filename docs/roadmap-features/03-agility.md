# Crypto-agility v2 and local source verification

`qscan crypto-agility emit` and the `--crypto-agility` shorthand still emit v1 by default. Select v2 explicitly to package a repository scan with operator profiles, an expiry time and a digest of the original scan. Every operation here runs offline.

## Emit a repository manifest

Provide a UTF-8 JSON array of 1 to 64 explicit profiles. This example describes a server with an unknown protocol and no declared authentication or key establishment mechanisms.

```json
[
  {
    "id": "source-project",
    "deviceClass": "server",
    "endpointRole": "server",
    "protocol": "unknown",
    "keyEstablishment": [],
    "authentication": [],
    "fallback": "unknown"
  }
]
```

Save the array as `profiles.json`. Choose the repository identity, commit and UTC expiry independently. The following example uses the checked-out commit and an expiry one day from now.

```sh
repository=example/project
commit=$(git rev-parse HEAD)
expires=$(node -p 'new Date(Date.now() + 86400000).toISOString()')
mkdir -p evidence
qscan crypto-agility emit . --manifest-version 2 \
  --repository "$repository" --commit "$commit" \
  --profiles profiles.json --expires-at "$expires" -o evidence/crypto-agility.json
qscan crypto-agility validate evidence/crypto-agility.json
qscan crypto-agility verify evidence/crypto-agility.json \
  --source evidence/qscan-v1.json --repository "$repository" --commit "$commit" \
  --profiles profiles.json --expires-at "$expires"
```

To convert an existing v1 scan, replace the scan path after `emit` with `--source path/to/scan.json`. Its generator must be qScan and its subject must already match the supplied repository and commit. The bridge preserves the original generation time. Expiry must follow generation. An older record can be converted for archival use even after its expiry.

File output uses new files only. Keep the exact `qscan-v1.json` next to the v2 file. The CLI writes that copy unless the input already occupies that path. For stdout, a fresh scan creates `qscan-v1.json` in the working directory and a conversion leaves the source in place. Use a fresh directory for each scan. Review paths, repository identifiers, policy and credential URLs in the source before sharing it.

## Interpret the results

- `validate` accepts v1 and v2. V2 checks include schema fields, calendar timestamps, digest shape, unique IDs, reference targets and the expiry interval. Validation is independent of the current clock.
- `verify` checks the qScan v2 projection against the supplied **local** source and expected identity. It recomputes the entire projection and SHA-256 over every original byte, including whitespace. It rejects expired documents and generation more than five minutes ahead. Pin `--profiles` and `--expires-at` to check those declarations independently. Without pins, the manifest supplies them.
- Positive family counts become inferred source-use claims. The v1 hybrid flag remains a declaration and a missing assertion remains unknown. Profiles cannot assert runtime evidence. URLs are never fetched. Unsigned inputs cannot establish signer identity, truth of the scan, live negotiation or deployed posture.
- Successful commands exit 0. Invalid documents during validation and failed verification exit 1. Usage, emission, file access and file size errors exit 2. JSON files are limited to 1 MiB and 16 levels of nesting. Duplicate keys, malformed UTF-8 and non-finite numbers are rejected.

The core exports `buildCryptoAgilityManifestV2(rawBytes, options)`, `encodeCryptoAgilityManifestV2(manifest)`, `validateCryptoAgilityManifestV2(value)` and `verifyCryptoAgilityManifestV2(value, rawBytes, options)`. The verifier accepts an optional `now` Date for reproducible checks.

## Interoperability and audit

The [v2 schema](https://github.com/quantakrypto/crypto-agility/blob/00341b6/schema/crypto-agility-v2.schema.json) and [qScan adapter](https://github.com/quantakrypto/crypto-agility/blob/00341b6/tools/qscan.py) define the format. The Apache-2.0 examples and qScan source fixture in `packages/core/test/fixtures/agility` come from that revision. The v2 byte fixture was produced by the Python adapter with its test profile and expiry. The two `.txt` files preserve line endings and compact encoding for byte comparisons.

The audit compared a fresh native emission against the Python adapter and its independent local evidence verifier. Both the expected bytes and digest matched. Regression cases cover legacy output, fixed reference bytes, altered sources and observations, mixed scan and conversion options, profile mutations, duplicate claims, malformed dates, unsupported references, expired records and existing output paths. The checks preserve source evidence and leave policy and trust decisions to the consumer.
