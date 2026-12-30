---
name: pqc-review
description: Review a pull request or migration for post-quantum readiness changes by comparing two qScan JSON reports. Use to identify new and resolved occurrences, severity changes, inventory deltas and gaps in comparability.
---

# Review a cryptographic change

Obtain trusted full JSON scans for the base and candidate revisions. Record their provenance. Baseline suppression files and SARIF are unsuitable inputs. Use Node.js 20+ and trusted qScan 0.13.0. Use a trusted installation of `@quantakrypto/qscan@0.13.0` outside both checkouts. Avoid running package managers or project scripts in a candidate checkout.

If either report is missing, use the same scanner, settings and relative scan root on both authorized snapshots. For example, run the following once from each clean snapshot with `report` set to a different absolute path outside both trees. Never switch or overwrite a user's working copy. A scan exiting 1 can still yield a report.

```sh
qscan . --no-config-file --format json --no-snippets -o "$report"
```

Set `before` and `after` to those files in chronological order and `out` to a fresh private directory. Keep artifacts local.

```sh
qscan diff "$before" "$after" --format json > "$out/diff.json"
```

Exit 0 means the comparison ran. On invalid input or a failed command, stop and identify which evidence must be regenerated.

- Check `comparable` first. If false, explain `warnings`, report `onlyBefore` and `onlyAfter` as observations and say what would make a rerun comparable. Do not claim fixes or regressions.
- If true, review `introduced`, `resolved` and `severityChanges`. Severity changes are already included in `persisting`. Check the actual code diff for moves, renames or edited matches before drawing conclusions.
- Review `assets`, `hndl` and `score` independently. An unchanged score can conceal a new occurrence offset by a removal. Highlight parameter-set changes even without findings.
- Lead with actionable regressions and cite the candidate file, line and rule. Separate verified changes, open questions and coverage limits. If only one snapshot is available, describe its state without attributing findings to the change.
