# Supply-Chain Assurance

How `quantakrypto-tools` targets the three pillars of OSS supply-chain assurance —
**OpenSSF Scorecard**, **SLSA / npm provenance**, and **SPDX/REUSE licensing** —
and where the project stands against each today. This operationalises the supply-chain section of [COMPLIANCE.md §5](COMPLIANCE.md).

The project's strongest asset here is the [zero-runtime-dependency](adr/0001-zero-runtime-dependencies.md)
posture: no transitive CVEs, no lifecycle scripts, a tiny dev-tool surface. That
buys several assurance checks for free; the gaps are process, not dependencies.

## 1. Targets vs. current status

> **Status as of 0.10.0 (published):** provenance is **live**, the
> Scorecard workflow is **wired**, `reuse lint` runs in CI (advisory), per-package
> `LICENSE` files ship in the tarballs, and the `v1` Action tag is **auto-moved**
> to each released commit on publish (see §3). The remaining gap is a repo
> setting: branch protection + required reviews.

| Pillar | Target | Status | Gap to target |
|---|---|---|---|
| **OpenSSF Scorecard** | A published score with a badge; act on findings each run. | **Wired** — [`scorecard.yml`](../.github/workflows/scorecard.yml) runs weekly + on push, uploads SARIF, and publishes the score. | Turn on **branch protection** + required reviews (a repo setting) to lift the remaining checks; add the badge once the first score publishes. |
| **SLSA provenance** | Link published artifacts to the source and build workflow. | The release workflow requests signed provenance on all six public npm packages. | Verify the release commit and attestation after every publication. |
| **npm provenance** | Authenticate the release workflow with GitHub OIDC. | The npm job requires trusted publishing and has read-only repository access. | Configure and maintain the trusted publisher on each package as described in §3. |
| **SPDX / REUSE** | `reuse lint` passes; licensing is machine-verifiable. | [`REUSE.toml`](../REUSE.toml) bulk declaration + `LICENSES/Apache-2.0.txt`; **per-package `LICENSE` now committed** (tarballs carry the Apache-2.0 text) and the stale `graphify-out/**` carve-out dropped. | `reuse lint` runs in CI (advisory) via the `supply-chain` job. |
| **Zero-dep enforcement** (ADR-0001) | No third-party runtime dep + no install lifecycle scripts, enforced by CI. | **Wired** — `scripts/check-zero-deps.mjs` gates the `supply-chain` CI job (was review-only). | — |

## 2. OpenSSF Scorecard

**Wired.** [`scorecard.yml`](../.github/workflows/scorecard.yml) runs
`ossf/scorecard-action` weekly + on push, uploads SARIF to the Security tab, and
publishes the score (OIDC `id-token: write`). The remaining step is to add the
badge once the first score publishes.

- **Free wins from zero deps:** `Pinned-Dependencies` (no third-party runtime
  deps; pin dev deps via `npm ci` + lockfile), `Vulnerabilities` (minimal surface),
  no dangerous lifecycle scripts.
- **Already in place:** CI (`Token-Permissions` are scoped read-by-default),
  `SECURITY.md`, `License`, issue/PR templates, a maintained changelog.
- **To raise the score:** enable **branch protection** + required code review on
  `main`; the [fuzz targets](THREAT-MODEL.md) and the release/provenance work below
  feed `Fuzzing` and `Signed-Releases`.

## 3. npm trusted publishing and provenance

The [release workflow](../.github/workflows/release.yml) uses [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) on GitHub-hosted runners. Node 24 supplies npm, and the workflow checks for npm 11.5.1 or newer. The npm job has read access to the source and permission to request a short-lived GitHub OIDC identity. Each public package publishes with provenance.

### Configure each npm package

Set up a GitHub Actions trusted publisher in the npm settings of each package under the `@quantakrypto` scope. The six package names are `core`, `qprobe`, `agent`, `mcp`, `qscan` and `sieve`.

| npm setting | Value |
|---|---|
| Organization or user | `quantakrypto` |
| Repository | `pqc-tools` |
| Workflow filename | `release.yml` |
| Environment | Leave blank |
| Allowed actions | Enable direct `npm publish`. Leave separate dist-tag management disabled. |

The workflow uses no stored npm publishing credential. After verifying the migration on all six packages, restrict traditional token publishing in npm and retire obsolete publishing credentials. GitHub Packages continues to use its own GitHub token in the [mirror workflow](../.github/workflows/github-packages.yml).

### Release and recovery

1. Record the release in the [changelog](../CHANGELOG.md) under the [versioning policy](VERSIONING.md). Publish the GitHub Release on the matching immutable `vX.Y.Z` tag. The workflow checks the tag and release metadata, builds and tests the packages, and checks the bundled Action.
2. npm publishes dependencies first. Existing versions are skipped. The workflow waits for all six versions to become publicly readable before a separate job advances the moving `v1` Action tag and the downstream mirrors run. The private Action ships through GitHub.
3. If npm rejects a package, verify that package’s publisher settings and direct publish permission. Retry failed jobs on the original release run after correcting the settings. Existing tags keep the workflow that shipped with them.
4. A manual dispatch defaults to a build and test run. Only `confirm=publish` authorizes npm publication. Select the matching version tag to preserve the release source. Manual dispatch leaves the Action tags and mirrors unchanged. A dry run or an already published version cannot verify npm authorization.
5. Check the version and provenance on each public package and compare the attested commit with the release tag.

## 4. SPDX / REUSE licensing

The project is uniformly **Apache-2.0**, copyright **"quantakrypto / Dandelion Labs JSC"**.
Rather than stamp a per-file `SPDX-License-Identifier` header into every source
file, we use a **bulk declaration**:

- [`REUSE.toml`](../REUSE.toml) declares `**` as `Apache-2.0` with the project
  copyright, plus carve-outs for generated/data files. This is the REUSE-spec
  machine-readable equivalent of per-file headers — `reuse lint` passes without
  modifying any source (consistent with the read-only-on-source constraint).
- [`LICENSES/Apache-2.0.txt`](../LICENSES/Apache-2.0.txt) holds the canonical
  Apache-2.0 text REUSE expects in the `LICENSES/` directory; the root
  [`LICENSE`](../LICENSE) remains the human-facing copy.
- **NIST ACVP vectors are explicitly excluded** — Sieve ships none
  ([ADR-0004](adr/0004-sieve-no-fabricated-vectors.md)); any operator-supplied
  vectors are uncommitted and out of REUSE scope (track provenance per
  [compliance/acvp-provenance.md](compliance/acvp-provenance.md)).

**To verify:** `reuse lint` (and wire it into CI alongside the build/test).

## 5. Ongoing posture (recurring gates)

Beyond the one-time setup, these are enforced continuously:
- **Scorecard weekly** ([`scorecard.yml`](../.github/workflows/scorecard.yml)) — track drift, act on regressions.
- **Cadence audit weekly** ([`supply-chain-audit.yml`](../.github/workflows/supply-chain-audit.yml))
  — `npm audit` over the dev surface (advisory; zero runtime deps means nothing ships)
  plus the two hard invariants below, re-checked even in weeks with no commits.
- **Dependency review on every PR** ([`ci.yml`](../.github/workflows/ci.yml) `dependency-review`)
  — blocks a PR that introduces a known-vulnerable dependency (`fail-on-severity: high`)
  or a copyleft-incompatible license.
- **SHA-pinned Actions, enforced** — [`scripts/check-action-pins.mjs`](../scripts/check-action-pins.mjs)
  fails CI if any `uses:` is on a mutable tag/branch instead of a 40-char commit SHA
  (Scorecard *Pinned-Dependencies*). Dependabot opens the bump PRs; the gate stops regressions.
- **Zero runtime dependencies**, enforced — [`scripts/check-zero-deps.mjs`](../scripts/check-zero-deps.mjs)
  ([ADR-0001](adr/0001-zero-runtime-dependencies.md)); a new runtime dep needs an ADR.
- **Lockfile integrity** — always `npm ci`; never run arbitrary lifecycle scripts.
- **`reuse lint`** on every push to keep licensing clean as files land.
- **Reproducible builds** — [`repro:check`](../.github/workflows/ci.yml) gates that the
  published tarballs re-create byte-for-byte from source ([validation/reproducible-build.md](validation/reproducible-build.md)).
