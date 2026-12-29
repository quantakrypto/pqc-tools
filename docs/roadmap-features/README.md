# qScan feature guides and review findings

Each guide includes how to use the feature, what changed during review and how to check its limits. All examples use local inputs unless a public package lookup or model-assisted generation is explicitly selected.

| Order | Feature | What to check |
| --- | --- | --- |
| 1 | [CycloneDX 1.6 export](01-cbom.md) | A scan with zero findings still exports observed primitives. Mixed or repeated evidence keeps distinct components and counts. |
| 2 | [Exact parameter sets](02-parameters.md) | Aliases share a row. Different parameter sets keep their own rows and references. |
| 3 | [Crypto-agility v2](03-agility.md) | Verify a manifest against the exact source bytes, operator declarations and intended repository. |
| 4 | [Historical comparison](04-comparison.md) | Review comparability warnings before treating a missing match as resolved. |
| 5 | [Detection accuracy](05-detection.md) | Review negative cases alongside measured recall, including cases that still require manual inspection. |
| 6 | [Dependency evidence](06-dependencies.md) | Match a package and its exact release. Unknowns remain explicit. |
| 7 | [Coverage and confidence](07-coverage.md) | Check skipped files, source language support and detector confidence before using the score. |
| 8 | [Detector packs](08-detectors.md) | Exercise custom wrappers in serial, worker and cached scans without loading project code. |
| 9 | [Remediation plans](09-remediation.md) | Keep replacement files private and apply only the reviewed digest after fresh verification. |
| 10 | [VS Code](10-vscode.md) | Check active buffers, Problems, workspace coverage and inventory locations in a trusted local project. |

## Suggested workflow

1. Save the original report outside the project with `qscan src --format json --no-snippets --require-coverage -o before.json`. An exit code of 1 can indicate findings or incomplete coverage. Read `coverage` first.
2. Export a CycloneDX inventory with `qscan src --cbom -o algorithms.cdx.json` and review exact parameter sets. Use `qscan dependencies package-lock.json` separately for package evidence.
3. Use the editor to inspect affected lines. Save and review a private remediation plan for supported changes. Run the project's tests after applying reviewed edits.
4. Repeat the original scan with the same flags into `after.json` and run `qscan diff before.json after.json`. Keep unknown coverage and missing dependency evidence visible during review.
