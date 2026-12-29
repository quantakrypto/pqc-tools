# quantakrypto Action

**Fail CI when new quantum-vulnerable cryptography lands.**

The Action runs [qScan](../qscan), writes a [SARIF](https://sarifweb.azurewebsites.net/) or JSON report, annotates new findings and can post a pull request summary. Use a [baseline](#how-baselines-work) to accept existing occurrences for the severity check. An optional mandate check evaluates the full scan.

It also runs the other two checks, selected with [`checks`](#running-more-than-a-scan):
**conformance** ([Sieve](../sieve), FIPS 203/204/205 against your own
implementation) and **probe** ([qProbe](../qprobe), a live TLS/SSH handshake
against an endpoint you own). `checks` defaults to `scan`, so a workflow that
never sets it behaves exactly as it always has.

## Quick start

```yaml
name: Quantum Readiness
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write   # required to upload SARIF to code scanning
  actions: read            # also required by upload-sarif (see note below)
  pull-requests: write     # only if you enable comment-pr

jobs:
  quantakrypto:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7

      - name: quantakrypto — Quantum Readiness Scan
        id: quantakrypto
        uses: quantakrypto/pqc-tools/packages/action@v1
        with:
          path: "."
          severity-threshold: "high"
          fail-on-findings: "true"
          format: "sarif"
          output: "quantakrypto.sarif.json"
          # baseline: ".quantakrypto/baseline.json"   # optional
          comment-pr: "true"
          github-token: ${{ github.token }}

      # Upload to GitHub code scanning (Security tab). Runs even if the scan
      # failed. Needs actions: read above, and Advanced Security on a private
      # repo — see the note below.
      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.quantakrypto.outputs.sarif-file }}
```

> **The SARIF upload needs two things beyond this snippet.**
>
> `permissions:` must include **`actions: read`** as well as `security-events:
> write`. Without it the upload validates your file, adds fingerprints, and then
> fails with `Resource not accessible by integration`, which reads like a problem
> with the SARIF rather than a missing scope.
>
> And code scanning itself requires **GitHub Advanced Security on private
> repositories**. It is free and always on for public repos; on a private repo
> without it the upload refuses with `Advanced Security must be enabled for this
> repository`. If you do not have it, drop the upload step: the scan still writes
> a job summary and annotates the diff, which is where most of the value is. Add
> `continue-on-error: true` if you would rather leave the step in place so it
> starts working the day it is enabled.

A ready-to-copy workflow lives at
[`examples/quantum-readiness.yml`](examples/quantum-readiness.yml).

## Inputs

| Input | Default | Description |
|---|---|---|
| `checks` | `scan` | Which checks to run: any comma-separated subset of `scan` (qScan), `conformance` (Sieve) and `probe` (qProbe). Defaults to `scan`, which is what this action did before, so an existing workflow is unaffected. |
| `probe-target` | | Hostname of a TLS/SSH endpoint you own, e.g. `api.example.com` (or `host:22`). Required when `probe` is selected. |
| `i-own-this` | `false` | Attest that you are authorised to probe `probe-target`. Required when `probe` is selected; the action will not make this statement on your behalf. |
| `conformance-impl` | | Command that runs your ML-KEM/ML-DSA/SLH-DSA implementation, e.g. `node ./impl.js`. Required when `conformance` is selected. |
| `conformance-param` | `ml-kem-768` | Parameter set for the conformance battery. |
| `mode` | `scan` | `scan` writes a report and gates the build; `comment-plan` posts a deterministic PQC migration plan as a PR comment and **never** fails the build. |
| `path` | `.` | Directory (or file) to scan, relative to the repo root. |
| `ignore` | | Extra paths to exclude, comma- or newline-separated (the CLI's repeatable `--ignore`). Use it for content, fixtures or docs that *describe* cryptography without using it: they match the detectors and become findings you never wanted. A baseline is the wrong tool there, because it files them as known debt rather than as not-code. |
| `include` | | Restrict the scan to paths matching these patterns, comma- or newline-separated. Empty scans everything not excluded. |
| `severity-threshold` | `high` | Minimum severity for the severity check. Choose `critical`, `high`, `medium`, `low` or `info`. |
| `fail-on-findings` | `true` | Fail on new findings at or above the threshold. Set `false` to disable this check. A configured mandate still applies. |
| `format` | `sarif` | Report format written to `output`: `sarif` or `json`. |
| `output` | `quantakrypto.sarif.json` | Path of the report file to write (relative to the workspace). |
| `baseline` | _(none)_ | File written by `qscan --write-baseline`. Each accepted occurrence suppresses one match for the severity check. |
| `detector-pack` | _(none)_ | One local [detector pack](../../docs/roadmap-features/08-detectors.md) inside the workspace. |
| `require-coverage` | `false` | Fail scan mode on incomplete or empty coverage, independently of severity and baseline suppression. Read `coverage-status` for the result. |
| `compare-with` | _(none)_ | Workspace path to a previous qScan JSON report. Adds pre-baseline changes to the job summary in scan mode. |
| `comment-pr` | `false` | When `true` (and a token + PR context exist), post a summary comment on the PR. Never fails the build. |
| `github-token` | _(none)_ | Token used to comment on the PR. Usually `${{ github.token }}`. |
| `redact-snippets` | `false` | Omit source snippets from all findings in the report. The Action always omits sensitive snippets. Inventory locations contain only file paths and coordinates. |
| `mandate` | _(none)_ | Comma/space-separated compliance mandate ids to gate against (`cnsa-2.0`, `nist-ir-8547`). Deadline-aware: reports each prohibited finding with its clause + deadline, fails the build only once a disallow deadline has passed. Independent of `fail-on-findings`; empty disables the gate. |
| `lead-months` | _(none)_ | Start enforcing a disallow deadline this many calendar months early in UTC. Use `0` for the deadline itself. |
| `fail-now` | `false` | When `true`, fail on any `mandate`-prohibited finding immediately, regardless of its deadline. |
| `policy` | _(none)_ | Path to an org crypto-policy JSON (workspace-relative). With `mandate`, families the policy permits/is transitioning are annotated and exempt from the early gate (`lead-months`/`fail-now`); a passed disallow deadline still fails. |

## Outputs

| Output | Description |
|---|---|
| `findings-count` | Number of findings at/above the threshold, after baseline. |
| `sarif-file` | Path of the report file that was written. |
| `readiness-score` | Post-quantum readiness score, 0 (worst) – 100 (no classical asymmetric crypto found). |

## Running more than a scan

`checks` takes any comma-separated subset of `scan`, `conformance` and `probe`,
so one step covers all seven combinations.

Each selected check writes a section of the job summary. The report file, outputs and [build gates](#exit-behavior) come from `scan`. A probe or conformance result is advisory for the job. Invalid inputs such as an unknown check, a missing `conformance-impl` or missing ownership attestation fail configuration validation.

If the primary TLS or SSH handshake fails, the summary reports unknown readiness. On a platform-triggered probe, the Action returns `status: failed` and a null score. The `readiness-score` output always describes the static scan when one ran.

```yaml
      - uses: quantakrypto/pqc-tools/packages/action@v1
        with:
          checks: "scan,conformance,probe"

          # conformance (Sieve) — drives YOUR implementation over the stdin/stdout
          # JSON protocol, so the command must exist in this repository.
          conformance-impl: "node ./pqc/impl.js"
          conformance-param: "ml-kem-768"

          # probe (qProbe) — a benign, unauthenticated handshake against one
          # endpoint. `i-own-this` is your attestation and is REQUIRED; the action
          # will not make it for you, and qProbe refuses to run without it.
          probe-target: "api.example.com"
          i-own-this: "true"
```

- **Review the implementation command.** The conformance check executes repository code, including contributor code on fork pull requests. Restrict the check to trusted revisions.
- **Probe only endpoints you are authorized to test.** The workflow must explicitly set `i-own-this` to `true`.
- **Check that Sieve reached a verdict.** If the implementation cannot run or no non-advisory check completes, the platform records a failed assessment. Review the job summary before relying on the result.

## Reporting to the quantakrypto platform

When a repository is connected at [quantakrypto.com](https://quantakrypto.com),
the platform triggers this action with a `repository_dispatch` and the action
posts the result back. That is the **only** case in which it makes an outbound
request, and it is constrained on purpose:

- it runs only for a `repository_dispatch` event, never on `push`, `pull_request`
  or `workflow_dispatch`;
- the callback URL must be `https://quantakrypto.com`. Any other origin is
  refused, so a forged dispatch cannot redirect the callback (which carries a
  one-time token) to a host of the attacker's choosing;
- redirects are refused rather than followed, and the request times out;
- the token is registered as a secret with the runner, so it is masked in logs.

The scan callback includes the readiness score, summary, finding metadata and available inventory. It includes file paths and line numbers and omits source snippets. The callback uses the full scan before baseline suppression.

## Comment-only migration plan (`mode: comment-plan`)

Set `mode: comment-plan` to post a deterministic, prioritized PQC migration plan
as a pull-request comment instead of gating the build. This mode **never fails
the job** — it is advisory, useful for gradually adopting the tool on a legacy
codebase before you turn on `fail-on-findings`.

```yaml
      - name: quantakrypto — Migration plan comment
        uses: quantakrypto/pqc-tools/packages/action@v1
        with:
          mode: "comment-plan"
          path: "."
          comment-pr: "true"
          github-token: ${{ github.token }}
```

## Readiness badge

Show your post-quantum posture in your README. The badge is served from
`quantakrypto.com`, so embedding it is also a backlink.

**Static call-to-action** (zero setup):

```markdown
[![Post-quantum readiness](https://quantakrypto.com/badge)](https://quantakrypto.com/tools)
```

**With your score** — the number comes from the action's `readiness-score`
output; the badge colours itself (green ≥ 80, amber 50–79, red < 50):

```markdown
[![Post-quantum readiness](https://quantakrypto.com/badge?score=82)](https://quantakrypto.com/tools)
```

> The badge renders the score you pass it. It is **self-reported by your CI and
> not independently verified by quantakrypto** — treat it as a status shield, not
> an attestation.

**Keep the score current from CI** — add this step after the scan (requires
`permissions: contents: write`). It rewrites the `?score=` in your README on
`main` whenever the score changes:

```yaml
      - name: Update readiness badge
        if: github.ref == 'refs/heads/main'
        env:
          SCORE: ${{ steps.quantakrypto.outputs.readiness-score }}
        run: |
          sed -i -E "s#(quantakrypto\.com/badge\?score=)[0-9]+#\1${SCORE}#g" README.md
          if ! git diff --quiet README.md; then
            git config user.name  "quantakrypto-bot"
            git config user.email "bot@users.noreply.github.com"
            git commit -am "chore: post-quantum readiness ${SCORE}/100"
            git push
          fi
```

## Exit behavior

In scan mode, either of two checks can fail the job with exit code 1.

- **Severity.** When `fail-on-findings` is `true`, any occurrence at or above `severity-threshold` that remains after baseline suppression fails the job.
- **Mandate.** A prohibited finding fails the job at its disallow deadline or earlier under `lead-months` or `fail-now`. The mandate check evaluates all findings even when the severity check is disabled or a baseline accepts them. A policy acknowledgement applies only to early enforcement.

The Action writes the report, sets outputs and annotates new findings before applying these checks. Input errors and scan failures also fail the job.

## Compare with a previous scan

Save an earlier run's `format: json` artifact and restore it to a path such as `history/before.json` inside the workspace. Configure `path: src` in both runs so the scanner skips the artifact. Set `compare-with: history/before.json` in the later run. Keep the same workspace path, scanner version and filters across runs.

The job summary shows changes in findings, severity, readiness, HNDL and inventory before baseline suppression. The comparison leaves the report, PR comment and gates unchanged. Partial or mismatched scans show observations only. An invalid, missing or out-of-workspace report fails the step, as does a report that points to the current output.

## How baselines work

The Action and [qScan](../qscan#baselines) share a versioned baseline. A source fingerprint identifies a rule, file path and whitespace-normalized snippet. It survives line shifts. Version 2 accepts one occurrence per fingerprint unless the optional `counts` map specifies a higher total. If you accept two identical occurrences in a file and a pull request adds a third, the Action reports one new occurrence.

1. Run `qscan .` on a trusted revision and review the findings. Use the same scan root and path filters as the Action.
2. Create the parent directory with `mkdir -p .quantakrypto` and run `qscan . --write-baseline .quantakrypto/baseline.json` to capture the reviewed scan.
3. Commit the file and set `baseline: ".quantakrypto/baseline.json"` in the workflow. Review the changes before refreshing a baseline.

**Migrating from version 1.** An old source fingerprint accepts at most one occurrence. Old dependency advisory entries no longer suppress findings because they grouped every advisory on a manifest together. Version 2 distinguishes packages and advisory IDs within each manifest. Review any resurfaced findings before regenerating the baseline. Dependency advisory checks require a separate [qScan `--audit` run](../qscan#dependency-advisories). The Action's static scan does not run those external tools.

The baseline affects inline annotations, the new finding count and the severity check. The report file, readiness score, platform inventory and mandate check retain the full scan. A missing or malformed baseline produces a warning and suppresses nothing.

## Design

- **Shared scanning and reporting.** The Action calls `runQscan` and `renderReport` from [`@quantakrypto/qscan`](../qscan), then uses the baseline helpers in [`@quantakrypto/core`](../core) for its severity check. It delegates conformance to [Sieve](../sieve) and endpoint checks to [qProbe](../qprobe).
- **One place decides what a result means** — the payload the platform receives
  is built in [`src/platform.ts`](src/platform.ts), not in the user's workflow.
  It used to be `jq` inside every repository that installed us, which meant a bug
  in it could never be fixed for anyone who had already committed it. A
  conformance run whose implementation could not start was reported as ~35
  high-severity crypto defects; correcting the `jq` changed only what *new*
  repositories would generate. Here, it is fixed for everyone on their next run.
- **Output-injection hardened** — a finding's `file`/`message`/`ruleId` come from
  the *scanned* repo, so in a fork PR they are attacker-controlled. Two sinks the
  Action writes with a token are escaped accordingly:
  - the **PR-comment Markdown table** — every cell is escaped by `mdCell`
    ([`src/escape.ts`](src/escape.ts)): pipes (`\|`), backticks, CR/LF, and HTML
    (`&`, `<`, `>`) so a crafted filename cannot break the table or inject HTML;
  - the **`::error file=…,line=…::message` workflow command** — the message is
    `escapeData`-encoded (`%`, CR, LF → `%25`/`%0D`/`%0A`) and command properties
    are `escapeProperty`-encoded (additionally `,` → `%2C`, `:` → `%3A`) in
    [`src/io.ts`](src/io.ts), so an attacker-named file cannot break out of the
    command.
- **Zero runtime dependencies** — only `@quantakrypto/core` + `@quantakrypto/qscan` (and Node
  built-ins). The small slice of the GitHub Actions toolkit this action needs
  (input parsing, outputs, annotations, PR comments) is implemented directly in
  [`src/io.ts`](src/io.ts) and [`src/main.ts`](src/main.ts); no `@actions/core`
  or `@actions/github`.
- **Testable core** — input parsing, the threshold→exit decision, summary
  rendering, the escaping helpers, and the annotation wire format are pure
  functions, unit-tested with `node:test` (no real runner required).

## License

Apache-2.0

## Support & training

Questions, commercial support, or post-quantum readiness training for your team —
visit **[quantakrypto.com](https://quantakrypto.com)** or email
**[hello@quantakrypto.com](mailto:hello@quantakrypto.com)**.
