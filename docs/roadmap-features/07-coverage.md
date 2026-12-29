# 7. Scan coverage and finding confidence

Run `qscan . --format json --require-coverage` to gate a build on coverage. A non-complete scan exits 1 even when no severity crosses the policy threshold. A rejected baseline write is an error and leaves the baseline untouched. In the Action use `require-coverage: "true"` in scan mode and consume `coverage-status`. Existing workflows keep their default gate.

## Reading the report

`coverage` in JSON, SARIF run properties and readiness evidence counts scanned files, supported source files, skipped entries by reason, audit diagnostics and raw findings by detector confidence. The terminal, Action summary and MCP report use the same description. JSON keeps the existing numeric inventory calculation for compatibility and also sets `inventory.readinessStatus` to `unknown` for empty scans or `partial` for incomplete scans. Check coverage before interpreting the numeric field. The Action leaves its score output blank on empty scans. Counts precede baseline suppression and triage. Detector confidence describes each match. It does not estimate the probability that the project is safe.

- `empty` means that no files reached detection.
- `partial` records read errors, size limits, generated or minified inputs, incomplete audit data, all scopes disabled or a source scan without supported source files.
- `complete` applies within the selected scope. Filters, ignored directories, symlinks and binary files are counted separately. Directory counts are entries, never estimates of the files beneath them. A supported source file does not establish coverage of every language in a mixed project. Inspect the source count alongside the status.

## Audit

Earlier totals omitted size and path-based skips, and empty scans could receive a clean-looking summary. The walker now reports skipped entries before dispatch. Tests in `packages/core/test/coverage.test.ts` compare serial, fallback and worker results, verify the evidence hash and exercise disabled source, empty and missing inputs. CLI and Action tests cover the opt-in gate and summary. Skipped paths and file contents stay out of these counters.
