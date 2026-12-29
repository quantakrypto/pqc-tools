# @quantakrypto/qscan

**Find quantum-vulnerable cryptography in any codebase.**

See the [feature guides](../../docs/roadmap-features/README.md) for native v2 manifests, historical comparisons, exact package inventories, coverage gates, detector packs and offline remediation plans.

`qscan` walks a project and reports where it relies on classical asymmetric
cryptography (RSA, (EC)DH, ECDSA, EdDSA, DSA, …) — the algorithms broken by a
sufficiently large quantum computer, and the ones exposed to *harvest-now,
decrypt-later* (HNDL) attacks today. It scans source files, dependency
manifests, and configuration, then prints a readiness score and a concrete next
step.

- **Zero runtime dependencies.** Node built-ins only; the engine is
  [`@quantakrypto/core`](../core).
- **CI-friendly.** A baseline lets you accept known occurrences for the severity check. The optional mandate check still evaluates every finding.
- **Multiple formats.** `human` (default), `json`, SARIF 2.1.0 for code-scanning
  dashboards, a CycloneDX 1.6 **CBOM** for compliance tooling, an ISO 27001
  A.8.24 **evidence** report, and an **OpenVEX** 0.2.0 document for VEX pipelines.
- **Fast on big repos.** Optional worker-thread parallelism (`--parallel`) and
  git-aware incremental scanning (`--changed`).

## Language coverage

Inline crypto detection currently covers **JavaScript/TypeScript**, **Python**,
**Go**, **Java/Kotlin/Scala** (JCA + BouncyCastle), **C#/.NET**, **Rust**, **Ruby**,
**PHP** (openssl / phpseclib3 / libsodium), **Elixir** (`:crypto` / X509 / JOSE),
**C/C++** (OpenSSL, Mbed TLS, wolfSSL), **Swift** (CryptoKit / Security),
**Objective-C** (Security `SecKey*`), and **Dart/Flutter** (pointycastle /
`cryptography`), and **smart contracts** (Solidity/Move/Cairo on-chain
signature verification) source — **14 languages**. PEM key material, SSH keys (including
SSH-CA certificates), TLS/certificate config, reverse-proxy/gRPC TLS, WebAuthn/FIDO2,
code-signing, weak signature hashes (SHA-1/MD5), DKIM, SPIFFE/SPIRE, and dependency
manifests for **eight ecosystems** — npm (plus `yarn.lock` / `pnpm-lock.yaml`),
PyPI, Cargo, Go modules, Maven, RubyGems, NuGet, and Composer — are detected in **any**
file regardless of language.

qScan is **honest about coverage**: if a scan walks files but finds none in a
supported source language, it says so and will **not** present a bare `100/100`
as a clean bill of health — the crypto may simply live in a language it can't
read yet. Always check the `analyzed` count in the report before relying on the
score.

## Install

```bash
npm install -g @quantakrypto/qscan
# or run without installing
npx @quantakrypto/qscan .
```

Requires Node ≥ 20.

## Usage

```bash
qscan [path] [options]
```

`path` defaults to the current directory (`.`).

### Options

| Flag | Description | Default |
| --- | --- | --- |
| `--format <human\|json\|sarif\|cbom\|evidence\|vex>` | Output format. | `human` |
| `--detector-pack <file>` | Add a local [JSON detector pack](../../docs/roadmap-features/08-detectors.md). Repeatable. | — |
| `--require-coverage` | Fail on empty or incomplete [scan coverage](../../docs/roadmap-features/07-coverage.md). | `false` |
| `--cbom` | Alias for `--format cbom` (CycloneDX 1.6 CBOM). | — |
| `-o, --output <file>` | Write the report to a file instead of stdout. | stdout |
| `--severity-threshold <level>` | Exit 1 if any finding is at/above this level. One of `critical`, `high`, `medium`, `low`, `info`. | `high` |
| `--no-source` | Skip scanning source files for inline crypto. | scan on |
| `--no-deps` | Skip scanning dependency manifests. | scan on |
| `--no-config` | Skip scanning config files (TLS/certificates). Toggles config *detectors* — not the config file below. | scan on |
| `--config <path>` | Use this `quantakrypto.config.json` instead of auto-discovering one at the scan root. | auto |
| `--no-config-file` | Disable `quantakrypto.config.json` auto-discovery. | discovery on |
| `--ignore <pattern>` | Exclude paths matching `<pattern>`. Repeatable. | — |
| `--include <pattern>` | Restrict the scan to paths matching `<pattern>`. Repeatable. | all files |
| `--max-file-size <bytes>` | Skip files larger than `<bytes>`. | 2 MiB |
| `--no-default-ignores` | Don't skip `node_modules`/`.git`/`dist` by default. | ignores on |
| `--scan-minified` | Scan minified/generated/bundled files too. | skipped |
| `--changed` | Incremental: scan only files git reports as changed. | off |
| `--since <git-ref>` | With `--changed`, diff against `<git-ref>` (implies `--changed`). | working tree |
| `--parallel` | Scan using a worker-thread pool when the workload is large enough. | off |
| `--concurrency <n>` | Worker count for `--parallel` (implies `--parallel`). `0` forces serial. | CPU count |
| `--audit` | Check project dependency advisories and the declared source repository. Review stderr for skipped checks and incomplete coverage. | off |
| `--mandate <id>` | Gate findings against a compliance mandate's dated clauses (`cnsa-2.0`, `nist-ir-8547`; repeatable). Reports each prohibited finding with its clause + deadline; fails the build only once a disallow deadline has passed. Verdicts also ride in `--format json` (`mandateMapping`), `sarif` (`run.properties.mandate`), and `evidence` (hashed). | off |
| `--lead-months <n>` | Start enforcing a disallow deadline `n` calendar months early in UTC. Use `0` for the deadline itself. | — |
| `--fail-now` | Fail on any `--mandate`-prohibited finding, ignoring the deadline. | off |
| `--policy <file>` | Org crypto-policy JSON: adds §4 verdicts to `--format evidence`; with `--mandate`, permitted/in-transition families are acknowledged and exempt from the early gate (`--fail-now`/`--lead-months`), but a passed disallow deadline still fails. | — |
| `--profile <id>` | Standards regime for the migration-targets footer: `nist`, `cnsa-2.0`, `bsi-tr-02102`, `anssi`, `uk-ncsc`. | `nist` |
| `--tier <id>` | CNSA security tier for migration targets: `category-3`, `category-5` (alias for a profile). | — |
| `--hndl` | Score findings by harvest-now-decrypt-later exposure (reads `hndl.yml`; `qscan hndl init` scaffolds one). Annotates only; never changes the exit code. | off |
| `--triage` | BYOK LLM pass that re-ranks findings by real exposure and explains them. Never suppresses; never changes the exit code. Needs an API key. | off |
| `--triage-floor <level>` | With `--triage`, only triage findings at/above this level. | `medium` |
| `--context <level>` | How much source is shared with the LLM: `metadata`, `snippet`, `function`, `file` (key material redacted, best-effort — review with `--dry-run`). | `snippet` |
| `--dry-run` | Preview triage context without contacting the provider. The severity and mandate checks still determine the exit code. | off |
| `--llm-provider <name>` | BYOK provider: `anthropic` or `openai-compatible`. | `anthropic` |
| `--llm-model <id>` | Model id for the BYOK provider. | provider default |
| `--baseline <file>` | Suppress up to the accepted count of each fingerprint for the severity check. The mandate check includes suppressed findings. | — |
| `--no-snippets` | Omit source snippets from JSON and SARIF findings. Sensitive findings always omit snippets. | off |
| `--write-baseline <file>` | Write current findings as a baseline, then exit 0. | — |
| `--quiet` | Suppress the human summary banner. | off |
| `-v, --version` | Print version and exit. | — |
| `-h, --help` | Print help and exit. | — |

Run `qscan --help` for the full flag list and the subcommands `qscan hndl init` and `qscan crypto-agility emit|validate`.

JSON and evidence reports store only file paths and line or column coordinates in `inventory.assets[].locations`. Use `--no-snippets` when sharing a JSON or SARIF report that should also omit source text from individual findings.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Neither the severity check nor a configured mandate check failed, or qScan wrote a baseline. |
| `1` | An unsuppressed finding meets the severity threshold, or a mandate check failed. |
| `2` | Usage error or I/O failure. |

### Config file (`quantakrypto.config.json`)

qScan auto-discovers a `quantakrypto.config.json` at the scan root and applies it
under a strict precedence: **CLI flags > config file > built-in defaults**
(per-key). It encodes `include` / `exclude` / `maxFileSize` / `noDefaultIgnores`
/ `scanMinified`, the detector-family toggles, `severityThreshold`, and a
`baseline` path so CI and local runs share one policy. Point at a file elsewhere
with `--config <path>`, or disable discovery with `--no-config-file`. See
[docs/CONFIG.md](../../docs/CONFIG.md) for the full schema.

## Example output

```
qScan — quantum-vulnerable cryptography report
root: ./examples/vulnerable-app  •  files scanned: 2  •  qscan v0.9.0

3 findings  (2 high, 1 medium)
2 exposed to harvest-now-decrypt-later (HNDL).
Readiness score: 70/100

Top findings
  high     rsa-keygen      src/crypto.js:5
           RSA is not quantum-safe.
           → Use ML-KEM-768 (hybrid X25519MLKEM768).
  high     dep-vulnerable  package.json:7
           Dependency "node-forge" provides classical asymmetric crypto.
  medium   ecdh-usage      src/crypto.js:13
           ECDH is not quantum-safe.
           → Use a hybrid KEM (X25519MLKEM768).

Next step: migrate src/crypto.js — Use ML-KEM-768 (hybrid X25519MLKEM768).
```

Color is emitted only when writing the human format to an interactive terminal
(and is suppressed by the `NO_COLOR` environment variable). Reports written to a
file or piped are always plain text.

## Compare saved scans

Save both reports with the same scanner version, root, filters and audit settings. Keep them outside the scanned tree. The following commands read the reports locally and never rerun the scan.

```sh
qscan diff before.json after.json
qscan diff before.json after.json --format json
```

Use `qscan src --format json --no-snippets -o before.json` to capture the first report. Repeat after the change with `-o after.json`. The comparison preserves repeated matches and reports severity, inventory, readiness and HNDL changes. Missing coverage metadata, partial scans or different scopes produce observations only. JSON includes every occurrence and warning. A successful comparison exits 0 even when findings change. Invalid input exits 2.

## Baselines

A baseline records how many occurrences of each finding you accept. qScan, the GitHub Action and [`@quantakrypto/core`](../core) share the same format. The CLI removes accepted occurrences from the findings list. The inventory, readiness score and mandate check still cover the full scan.

For source findings, the fingerprint is a SHA-256 hash of the rule ID, file path and whitespace-normalized snippet. Moving a line within the file keeps its fingerprint. If you accept one occurrence and later add the same line again, the second occurrence counts as new.

For dependency advisories from `--audit`, the fingerprint includes the manifest path, package name and advisory ID. Accepting one advisory leaves other packages and other advisory IDs on that manifest in scope.

Review the full scan before accepting its findings. Use the same scan root, filters and audit options when you create and apply the baseline.

```bash
qscan .
mkdir -p .quantakrypto
qscan . --write-baseline .quantakrypto/baseline.json
qscan . --baseline .quantakrypto/baseline.json
```

Version 2 stores sorted, unique fingerprints. Each accepts one occurrence by default. The optional `counts` object records the total accepted for repeated fingerprints. This example accepts two occurrences of the same finding.

```json
{
  "version": 2,
  "fingerprints": ["0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0"],
  "counts": {
    "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0": 2
  }
}
```

**Migrating from version 1.** Each old source fingerprint accepts at most one occurrence. Version 1 grouped every advisory on a manifest under one fingerprint, so those entries no longer suppress advisories. Review the findings that reappear and regenerate the baseline with `--write-baseline` only after deciding which occurrences to accept. Include `--audit` to record reviewed dependency advisories. A missing or malformed file passed to `--baseline` exits with code 2.

## Incremental scans

In CI you usually only care about what a change introduced. `--changed` restricts
the scan to the files git reports as modified, which is a large win on big repos:

```bash
# Files modified in the working tree (staged, unstaged, and untracked).
qscan . --changed

# Everything that changed since a base ref (e.g. a PR base).
qscan . --changed --since origin/main
```

Outside a git work tree the changed-file list is empty (nothing is scanned),
rather than an error.

## Parallel scans

For large trees, route the scan through a worker-thread pool. qScan automatically
stays serial for small inputs, so `--parallel` is safe to leave on:

```bash
qscan . --parallel               # auto worker count (CPU cores)
qscan . --concurrency 4          # pin the worker count (implies --parallel)
```

## Supply-chain audit (`--audit`, opt-in)

A default scan stays offline. `--audit` also runs installed dependency audit tools and checks the declared source repository over the network. Their findings contribute to the report and severity check. The inventory retains algorithms found during the static scan.

```bash
qscan . --audit
qscan . --audit --format sarif -o qscan.sarif
```

### Dependency advisories

qScan looks for manifests at the scan root and runs the matching tools on `PATH`. Each `dep-advisory` finding identifies a package and advisory. JSON exposes these as `advisory.package` and `advisory.id`.

| Project input | Command |
|---|---|
| `Cargo.lock` or `Cargo.toml` | `cargo audit --json` |
| Each `requirements*.txt` | `pip-audit --format json --disable-pip --no-deps --strict -r <file>` |
| `package-lock.json` | `npm audit --json` |

For Python, provide fully pinned requirements, including transitive dependencies you want checked. Each file gets its own audit. qScan disables pip installation and dependency resolution, so coverage is limited to the listed pins. It skips `pyproject.toml` for dependency auditing with a diagnostic because project resolution requires pip. Export a pinned requirements file to include those dependencies. See [pip-audit usage](https://github.com/pypa/pip-audit#usage).

**Check coverage before accepting a result.** Missing tools, unsupported inputs, malformed reports, error responses and failed runs without advisory results produce diagnostics. An audit tool can also exit nonzero when it finds advisories. qScan keeps those findings when the report is valid. Diagnostics alone do not fail the scan, so a zero exit code can accompany an incomplete audit. Review stderr without `--quiet` or inspect `auditDiagnostics` on the result returned by `await runQscan(options)`.

### Source repository

qScan reads the first available root manifest among `package.json`, `Cargo.toml` and `pyproject.toml`. A missing repository declaration yields an informational finding. A repository that cannot be resolved or returns HTTP 404 or 410 yields a medium finding. Transient network problems produce a diagnostic.

The static detectors for pre-standard Kyber usage (`pqc-prestandard-kem`) and inconsistent parameter sizes (`pqc-parameter-mismatch`) also run during the default offline scan.

## CBOM (CycloneDX)

Emit a CycloneDX 1.6 **cryptographic bill of materials** — one
`cryptographic-asset` component per distinct (assetType, algorithm, discriminator),
with file:line occurrence evidence — for compliance and supply-chain tooling.
Findings are classified into their proper CycloneDX `assetType`: `algorithm`
(crypto usage), `certificate` (X.509), `related-crypto-material` (private/public
key material), and `protocol` (TLS):

```bash
qscan . --cbom -o qscan-cbom.json
# equivalently:
qscan . --format cbom -o qscan-cbom.json
```

The output is deterministic (sorted components and occurrences, stable serial
number), so re-running on an unchanged tree produces byte-identical CBOMs.

## VEX (OpenVEX)

Emit an **OpenVEX 0.2.0** document so the quantum-readiness posture flows into the
same supply-chain pipeline that already ingests CVE-based VEX:

```bash
qscan . --format vex -o qscan.openvex.json
```

One statement per rule (a synthetic `QK-<ruleId>` vulnerability), listing every
affected `file:line` product with `status: "affected"` and the rule's remediation
as the `action_statement`. PQC findings have no CVE, so qScan mints a stable
per-rule identifier rather than claiming one. qScan never reports `not_affected`
— only an operator can attest a mitigation — so downgrading a statement is left to
you to post-process. When `--triage` is also set, each verdict (exposure score /
priority / rationale) is carried in the statement's `status_notes`. Output is
deterministic (statements sorted by vulnerability, products deduped and sorted;
the `@id` derives from the finding set).

## Triage (opt-in, BYOK)

`--triage` adds an optional LLM pass that re-ranks and explains findings. Both live triage and `--triage --dry-run` preserve the exit code calculated from severity and mandate checks. A preview can therefore print the proposed context and still exit 1.

For live triage, supply your own key through `QK_LLM_API_KEY`, `ANTHROPIC_API_KEY` or `OPENAI_API_KEY`. Without a key, qScan skips live triage and returns the deterministic scan.

```bash
# Re-rank + annotate findings at/above the floor (default floor: medium).
qscan . --triage

# Only triage the most serious findings, with a specific provider/model.
qscan . --triage --triage-floor high --llm-provider anthropic --llm-model claude-sonnet-5

# Review the redacted context without a provider call or API key.
qscan . --triage --dry-run
```

Use `--context` to choose how much source the provider receives. The options are `metadata`, `snippet` (default), `function` and `file`. Redaction uses pattern matching and can miss sensitive content. Review the preview with `--dry-run` before enabling live triage.

## Remediation (`qremediate`)

`qremediate` proposes a patch for each supported finding. Verification checks that the target occurrence existed, that the patch removes it and that no new finding appears. The patch policy restricts the files it may change.

```bash
qremediate .                 # print a unified diff of every verified fix (default; writes nothing)
qremediate . --mode apply    # write the verified fixes into the working tree
qremediate . --mode pr       # commit them to a new branch and open a DRAFT PR (never merges)
```

For a simple Node TLS configuration using a legacy TLS 1.0 or 1.1 `secureProtocol` method, the codemod can replace it with `minVersion: 'TLSv1.3'`. Conflicting version settings require manual review.

Use `--llm` with the same credentials as `--triage` to request additional proposals.

```bash
qremediate . --llm --mode diff   # review LLM-proposed fixes as a diff first
qremediate . --llm --mode pr     # or stage them as a draft PR
```

**Review the diff and test the edited application before relying on a fix.** The verifier checks detector results. It cannot establish runtime compatibility. `--mode apply` writes to the working tree. Draft PRs use an isolated git worktree and require a manual merge.

### Review a saved remediation plan

Save proposals once when you need to apply exactly the edits you reviewed. An ordinary second `--llm` run can produce a different proposal. The following example uses an existing private directory outside the project.

```sh
qremediate . --save-plan ../private/fixes.json
qremediate . --review-plan ../private/fixes.json
qremediate . --apply-plan ../private/fixes.json --approve-plan "$REVIEWED_SHA256"
```

Review the diff and copy the printed SHA-256 into `REVIEWED_SHA256` separately. Add `--llm` only when saving to request model proposals. If the plan includes any model edits, applying also requires `--apply-llm`. Review and application run locally without a provider or git. Both recheck the current findings and original bytes, the patch policy and the verifier. A stale or invalid target stops the whole plan before writes.

**Keep plan files and reviews private.** The JSON includes full replacement files, which can contain secrets. Saving refuses to overwrite an existing file. A digest identifies the reviewed bytes and does not authenticate the author. Keep a backup and avoid concurrent edits. Recovery after an I/O failure is best effort.

## CI

Fail the build on any high-or-worse finding, while tolerating an accepted
baseline:

```yaml
# .github/workflows/qscan.yml
name: qscan
on: [push, pull_request]

jobs:
  quantum-readiness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: actions/setup-node@v7
        with:
          node-version: 24
      - name: Scan for quantum-vulnerable crypto
        run: npx @quantakrypto/qscan . --severity-threshold high --baseline .quantakrypto/baseline.json

      # Optional: upload SARIF to GitHub code scanning.
      - name: Generate SARIF
        if: always()
        run: npx @quantakrypto/qscan . --format sarif -o qscan.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: qscan.sarif
```

## Programmatic API

The CLI is a thin shell over `runQscan`, which `@quantakrypto/action` reuses:

```ts
import { runQscan, EXIT } from "@quantakrypto/qscan";

const { result, exitCode, suppressed } = await runQscan({
  path: "src",
  format: "json",
  severityThreshold: "high",
  baseline: ".quantakrypto/baseline.json",
});

console.log(`${result.findings.length} findings, exit ${exitCode}`);
if (exitCode === EXIT.FINDINGS) process.exitCode = 1;
```

`runQscan` never touches `process` or stdout — it returns the rendered `report`
string and a suggested `exitCode`, leaving I/O to the caller. The package also
re-exports the argument parser (`parseArgs`, `defaultOptions`), severity helpers
(`severityRank`, `meetsThreshold`), and the **canonical** baseline utilities from
`@quantakrypto/core` (`fingerprintFinding`, `baselineFromFindings`, `applyBaseline`,
`loadBaseline`, `saveBaseline`) plus their legacy aliases (`fingerprint`,
`buildBaseline`, `readBaseline`, `writeBaseline`) for source compatibility.

## Examples

See [`examples/`](./examples) for a sample vulnerable project and the commands
to scan it.

## License

Apache-2.0

## Support & training

Questions, commercial support, or post-quantum readiness training for your team —
visit **[quantakrypto.com](https://quantakrypto.com)** or email
**[hello@quantakrypto.com](mailto:hello@quantakrypto.com)**.
