# Compare saved qScan reports

Use the same scanner version, scan root and filters for both snapshots. Keep the JSON files outside that root. A scan that finds a blocking issue still writes the requested report and exits 1.

```sh
qscan src --format json --no-snippets -o before.json
# Edit the project, then take the next snapshot.
qscan src --format json --no-snippets -o after.json
qscan diff before.json after.json
qscan diff before.json after.json --format json
```

The diff runs offline. The CLI and Action accept regular UTF-8 report files up to 64 MiB each and reject duplicate keys. It exits 0 on a successful comparison and 2 on invalid input. Human output displays up to 20 entries per section. JSON includes every entry. Neither form reproduces source snippets or finding messages.

```ts
import { compareScans } from "@quantakrypto/core";
import { readFile } from "node:fs/promises";

const before = JSON.parse(await readFile("before.json", "utf8"));
const after = JSON.parse(await readFile("after.json", "utf8"));
const diff = compareScans(before, after);
if (diff.comparable) console.log(diff.introduced, diff.resolved);
else console.warn(diff.warnings, diff.onlyBefore, diff.onlyAfter);
```

The same function accepts `scan` or `scanParallel` results. MCP `compare_scans` accepts both complete reports in `before` and `after` and returns text followed by JSON. The GitHub Action's `compare-with` input reads a prior JSON report inside the workspace and adds a pre-baseline comparison to the job summary. Keep the prior artifact outside the scan target and separate from the output. A valid comparison never changes the gate.

## Interpretation

- Each fingerprint counts once per occurrence. Line shifts preserve identity. For duplicates, matching equal severities first avoids treating a reorder as a severity change. `persisting` includes the occurrences listed in `severityChanges`.
- `bySeverity` counts visible findings. `score` and `hndl` come from the recorded inventory. Each delta is the later value minus the earlier value. `assets` groups count changes by algorithm, parameter set when present, kind and posture. It includes independent assets without findings.
- `scope.settings` fingerprints the effective detector ids, rule settings and file filters. Missing metadata, version or root differences, changed settings, file-list scans, baseline suppression, incomplete audits, skipped files, reduced file counts and unknown or partial coverage all prevent confirmation. `introduced` and `resolved` stay empty. `onlyBefore` and `onlyAfter` contain the unmatched observations and `warnings` explains why. Numeric deltas remain descriptive.
- Older reports without scope metadata are usable for inspection. A baseline file, SARIF or an endpoint report with an unknown readiness score is invalid.

## Audit and limits

The earlier score comparison could hide one added and one removed occurrence at equal severity. Baseline suppression also removes matches from the displayed findings while retaining full inventory totals. Regression tests cover these cases, duplicate reordering, line shifts, mixed raw and redacted inputs, parameter sets, serial and worker scans, malformed reports, temporary workspace boundaries and the CLI and MCP responses. The Action tests use local job-summary files.

A resolution means a previously recorded occurrence disappeared within comparable scope. Renaming a file or changing its matched text can appear as a removal and an addition. A legitimate file deletion can reduce coverage counts and leave a change unconfirmed. Filters can omit files in both runs. Equal counts and root strings cannot establish repository identity, detect every substitution of one file for another, or validate the contents of a supplied report. Use reports from a trusted source and review the code change before declaring migration complete.
