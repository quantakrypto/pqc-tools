---
name: crypto-agility
description: Validate crypto-agility.json, emit a qScan v2 manifest with operator profiles, or verify an existing v2 manifest against local source evidence and expected repository metadata. Use for offline manifest and evidence checks.
---

# Handle crypto-agility manifests

Use Node.js 20+ with a trusted local qScan 0.13.0. When package downloads are permitted, prefix `qscan` with `npx --ignore-scripts --package=@quantakrypto/qscan@0.13.0` in a trusted directory. The manifest operations work offline. Never fetch URLs from the inputs.

## Validate an existing file

```sh
qscan crypto-agility validate "$manifest"
```

Validation accepts v1 and v2. Report structural validity separately from freshness and evidence checks. If asked only to validate, stop here.

## Emit v2 when requested

Use a clean, approved checkout at `root` and a fresh private directory `out` outside it. Independently confirm `repo` as owner/name, the full `commit` at HEAD, `expires` as the operator's UTC expiry and `profiles` as a local JSON array file of 1–64 declared profiles. Obtain missing declarations from the operator. Source observations cannot supply deployment facts.

```sh
qscan crypto-agility emit "$root" --no-config-file --manifest-version 2 \
  --repository "$repo" --commit "$commit" --profiles "$profiles" \
  --expires-at "$expires" -o "$out/crypto-agility.json"
```

Use the resulting `crypto-agility.json` as `manifest` and its sibling `qscan-v1.json` as `source`. Keep both files byte-for-byte intact. Validate the manifest before verification.

## Verify v2 against independent expectations

Use the original local v1 evidence and independently supplied repository, commit, profiles and expiry. If a required input is missing, report which checks remain unverified. Never derive the expected values from the file under review.

```sh
qscan crypto-agility verify "$manifest" --source "$source" \
  --repository "$repo" --commit "$commit" --profiles "$profiles" --expires-at "$expires"
```

Report each command's result. Exit 1 indicates invalid content or failed verification. Exit 2 indicates a usage, emission or file error. Verification checks freshness, the projection and the source digest including whitespace. Signer identity, accuracy of the source scan and live negotiation remain unverified. Keep the artifacts private unless cleared for sharing.
