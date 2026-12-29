# Dependency cryptography inventory

`qscan dependencies` produces a separate JSON inventory of package releases, occurrences and reported cryptographic assets. It runs offline by default. It leaves scanner findings, readiness scores, baselines and policy gates unchanged. Package source evidence cannot establish runtime use or reachability in your application.

## Build a local inventory

```sh
qscan dependencies package-lock.json
qscan dependencies application.cdx.json --cbom package.cdx.json -o inventory.json
qscan dependencies --purl 'pkg:npm/example@1.2.3' --cbom package.cdx.json
```

Supply one input file or repeat `--purl`. The core API is `buildDependencyInventory(input, cbomBytes)`. Pass a parsed input object or an array of PURLs and an optional array of exact CBOM byte buffers.

- npm package-lock versions 2 and 3 contribute installed releases, including hoisted and nested dependencies. An alias uses the installed package name. Root dependency, development, optional and peer declarations identify direct installs. With a root record, other installs are classified as transitive relative to that root. Workspace links and missing versions appear under `unresolved`.
- CycloneDX JSON supplies release identities from `components[].purl`, including nested components. The dependency graph rooted at `metadata.component.bom-ref` distinguishes direct and transitive references. A component without a demonstrated relationship remains `unknown`.
- A JSON array or repeated `--purl` supplies explicit release coordinates. Use plain versioned PURLs, with `%40` for npm scopes. The supported subset requires a numeric release, optionally prefixed by `v` outside npm. npm requires a three-part version. Missing versions, ranges, qualifiers, subpaths and inconsistent component versions remain unresolved.

Identical PURLs share one entry while preserving each installation or SBOM reference under `occurrences`. Review both `packages` and `unresolved`. The output can contain internal names and paths. Keep it private unless reviewed for disclosure.

## Supply local evidence

Repeat `--cbom` for separate CycloneDX 1.6 JSON files. Each file must describe exactly one package via `metadata.component.purl`. The package must exist in the inventory at that exact version. A project-wide CBOM without a package PURL cannot be attached by guessing from the filename. This minimal input works as `package.cdx.json` for the explicit example above.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": {
    "component": {
      "type": "library",
      "name": "example",
      "version": "1.2.3",
      "purl": "pkg:npm/example@1.2.3"
    }
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "name": "AES-256",
      "cryptoProperties": { "assetType": "algorithm" }
    }
  ]
}
```

The reader accepts flat cryptographic asset components and records each name, type, optional reference and reported posture. An asset without a recognized posture remains `unclassified`. A record with no assets stays `unknown`. The evidence records the one-based CBOM argument position, SHA-256 of its original bytes and optional serial number. These identify the input without authenticating its publisher.

Duplicate package evidence, nonmatching subjects, mixed package and asset components, and ambiguous references are rejected. The CLI accepts up to 100 CBOM files, 8 MiB per input and 32 MiB of CBOM data combined. Output paths must be new files.

## Optional public lookup

Use `--opencbom` once for each public release you approve sending to the registry. Replace the illustrative PURL with a public release that actually appears in your inventory.

```sh
qscan dependencies package-lock.json --opencbom 'pkg:npm/example@1.2.3'
```

Only approved exact PURLs go into the request. No automatic query runs for the rest of the dependency graph. The command sends no lockfile, source, local paths, registry credentials or private registry URLs. A public PURL still reveals your interest in that package version. Review every approved coordinate, particularly for SBOMs and explicit PURL lists where visibility cannot be determined reliably.

The command rejects approvals for absent releases, packages with local evidence, explicitly private components and unsupported ecosystems. For npm lockfiles, every occurrence must identify the corresponding public registry tarball at `registry.npmjs.org`. Supported lookup types are `npm`, `pypi`, `maven`, `golang`, `cargo` and `nuget`. The CLI groups up to 100 distinct approved releases into one HTTPS POST to `https://opencbom.com/api/v1/lookup`, with redirects disabled, a five-second timeout, a 2 MiB response cap and no retries. Builds and the core library never initiate a lookup.

The [OpenCBOM API](https://opencbom.com/api/v1/openapi.json) may return a different scanned version when the requested release is unavailable. qScan accepts reported algorithm names only when the PURL, requested version, scanned version and exact-match fields agree. A different release, an unassessed package or a scan without classified evidence remains `unknown`. The report retains available scan date, scanner and analysis coverage. `lookup.complete` describes request processing only. Failure or an invalid response preserves local evidence, marks lookup failures and exits 2. Invalid inputs and file errors also exit 2. A completed inventory exits 0 even when coverage includes unknowns.

Registry data comes from [OpenCBOM](https://opencbom.com/) under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). qScan selects exact releases, deduplicates algorithm labels, and summarizes coverage. Reports include attribution, license, transformation details and a digest of accepted response bytes. Preserve attribution when sharing derived data.

## Audit

Synthetic fixtures exercise private and mixed registry installs, scoped aliases, nested and hoisted packages, duplicate occurrences, dependency cycles, unsupported coordinates, conflicting evidence, empty records and wrong-version fallbacks. Mocked transports check the exact request, ensure unapproved names stay local, and cover failed, redirected, oversized, malformed and truncated responses. The optional live check exercises the built CLI with the two public examples from [OpenCBOM’s OpenAPI definition](https://opencbom.com/api/v1/openapi.json) and a control version. It runs from an empty temporary directory and reads no project inventory.

Run `npm run build` and then `npm run test:opencbom-live` to send exactly `pkg:npm/jsonwebtoken@9.0.3`, `pkg:maven/org.bouncycastle/bcprov-jdk18on@1.87` and `pkg:npm/jsonwebtoken@0.0.0` in one request. The check expects classified evidence for both exact releases and no assets for the mismatched control. It reports the response digest and provider coverage. Registry availability, scanned versions and evidence can change. The ordinary tests and CI stay offline for this integration.
