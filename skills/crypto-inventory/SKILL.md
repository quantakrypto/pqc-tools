---
name: crypto-inventory
description: Produce or interpret a CycloneDX 1.6 cryptographic bill of materials (CBOM) using qScan. Use to catalog cryptographic assets, exact parameter sets, occurrence counts and source evidence, including assets with no findings.
---

# Build a cryptographic inventory

Set `root` to the absolute path of the approved local project and `out` to a new private directory outside it. Use Node.js 20+ and trusted qScan 0.13.0. If downloading is allowed, prefix each `qscan` command with `npx --ignore-scripts --package=@quantakrypto/qscan@0.13.0` from a trusted directory.

Run both exports against the same unchanged source with project configuration discovery disabled. For a supplied CBOM alone, report coverage as unknown unless accompanied by the matching scan.

```sh
qscan "$root" --no-config-file --format cbom -o "$out/cbom.json"
qscan "$root" --no-config-file --format json --no-snippets -o "$out/scan.json"
```

Check each result separately. A threshold exit of 1 can leave a usable report. Stop on errors or missing output. Check `coverage.status`, skipped files and diagnostics in the scan. Label an empty or incomplete inventory accordingly.

- Check `bomFormat` and `specVersion`, then select components with `type` equal to `cryptographic-asset`. Use `bom-ref` for identity and `cryptoProperties.assetType` for classification.
- Preserve `algorithmProperties.parameterSetIdentifier` where present. Cross-check `inventory.assets` for family, kind and parameter set. Keep ML-KEM-768 and ML-KEM-1024 separate. Leave unspecified sets unknown.
- Read `quantakrypto:posture` and `quantakrypto:occurrenceCount` from the component's string-valued properties. Show a representative `evidence.occurrences` location. Independent assets can have only five examples even when the count is larger.
- Report paths to the two artifacts and summarize by asset type, name, exact set, posture and count. Distinguish independent observations from findings. A reference in source alone cannot establish runtime use. Review paths and metadata before sharing either file.
