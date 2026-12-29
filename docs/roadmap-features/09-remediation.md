# Review and replay a remediation plan

Use a saved plan to preserve the exact edits shown during review. The project path can be a directory or a single regular file. Choose a private plan location outside the project. The JSON contains full replacement files, including any secrets already present in those files. Treat the diff output as sensitive too.

```sh
mkdir -m 700 ../private-review
qremediate . --save-plan ../private-review/fixes.json
qremediate . --review-plan ../private-review/fixes.json
```

Read the displayed edits and record the SHA-256 from the review independently. Set `REVIEWED_SHA256` to that value and apply the plan to the intended checkout.

```sh
qremediate . --apply-plan ../private-review/fixes.json --approve-plan "$REVIEWED_SHA256"
```

If you want model proposals, add `--llm` when saving. A plan containing any model edit requires an additional `--apply-llm` during application. Both review and application are offline. They never request a provider key, generate a new model response, create a branch or open a pull request.

## API and format

`runRemediate` accepts `savePlan` or `reviewPlan` in `mode: "diff"` and `applyPlan` with `approvePlan` in `mode: "apply"`. Pass `llm: false` for review and application. The API returns `planDigest` for a saved, reviewed or applied plan and `written` for changed project files. CLI failures exit 2. Programmatic validation and I/O failures reject the promise. Plans use the actual local scanner and filesystem. Custom scan, read and write hooks are unavailable for these operations.

The CLI creates a new file exclusively with mode `0600` on POSIX systems. It reports when no verified proposal is available and leaves no empty plan. Format version 1 stores the tool version and one verified proposal per target. Each entry records a relative path, rule, source, line, optional column, finding fingerprint, original file SHA-256 and full proposed text. There are no timestamps or absolute checkout paths in the metadata. Identical verified inputs and proposals yield identical plan bytes. The review displays changes with control characters escaped. Keep the reviewed digest separate from the artifact. Computing approval automatically from the current file discards the protection against a change since review.

Plans have a 16 MiB limit on both save and load. The reader rejects duplicate JSON member names, including escaped equivalents. Source files must pass the path policy and UTF-8 checks before a proposal request. Model hooks run only when explicitly enabled.

Each file receives at most one replacement. A verified codemod takes priority even when a different finding appears earlier in the file. Review and application report any remaining findings in edited files. Run another pass after applying the selected edits to address those deferred findings.

## Audit and limits

The previous workflow generated new proposals on each run, so an approval on a later invocation could write an edit that nobody had reviewed. The saved plan now binds approval to the complete artifact. A fresh scan must still find each target at its recorded coordinates. The original bytes must match, the current deterministic codemod must reproduce any proposal labeled as a codemod, and every patch must pass the current policy and verification pipeline. A different version, edited input, duplicate target, missing finding or failed check stops the entire application before it writes.

Regression tests use a changing simulated provider and confirm a single proposal call across save, review and apply. They exercise a mixed plan, stale second targets, malformed plans, changed digests, forged source labels, protected files, path traversal, links, byte preservation and a simulated second-file write failure. Tests confirm that earlier files stay unchanged after preflight failure and that rollback restores both originals after the simulated I/O failure.

The digest identifies content. It cannot establish who approved it or whether the application remains correct. Plans can also apply to another checkout with identical target paths, bytes and findings. Review the selected checkout, back up changes and avoid concurrent editors. Targets must be regular UTF-8 files without symlinks or hard links. Each target needs an open descriptor during verification. The writer attempts to restore all started files on failure, but multi-file updates cannot guarantee recovery after power loss, concurrent writes or a failed rollback. Run application tests and review the final working tree.
