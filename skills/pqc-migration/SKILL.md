---
name: pqc-migration
description: Turn qScan findings and a cryptographic inventory into a phased post-quantum migration plan. Use for prioritization, compatibility and rollout planning or a private review of deterministic qremediate proposals.
---

# Plan a post-quantum migration

Use a trusted qScan JSON report for the requested revision. If needed, set `root` to the absolute project path and `out` to a fresh private directory outside it. Use Node.js 20+ and the binaries from `@quantakrypto/qscan@0.13.0`. When package downloads are allowed, prefix each binary with `npx --ignore-scripts --package=@quantakrypto/qscan@0.13.0` in a trusted working directory.

```sh
qscan "$root" --no-config-file --format json --no-snippets -o "$out/scan.json"
```

A severity gate exit of 1 can still provide the report. Stop on scan errors or missing output. Record the revision, coverage gaps and whether project configuration was used.

## Sequence the work

1. Group findings by the integration that must change together. Trace each to relative source locations and check `inventory.assets` for existing parameter sets. Separate signing and verification from key establishment and data protection.
2. Start with `hndl` findings where confidentiality must persist for years. Confirm retention periods, exposed data flows, signing lifetimes, dependency support and peer capabilities with available evidence. Flag unknowns for the owner.
3. Make a table with a phase, affected integration, rationale, owner if known, prerequisites, compatibility test and rollback criterion. Allow for clients and verifiers to support new formats before producers switch. Include monitoring and a separate retirement decision for legacy support.
4. Define acceptance evidence per row, such as an interoperability result for each supported client, a restore test for archived data or a comparable rescan. Use existing maintained libraries and documented protocol options. Leave unresolved implementation choices explicit.

## Optional review of proposed edits

Only if requested, use the same checkout and fresh output directory. Plans contain complete replacement files and may include secrets. Keep plans and diffs local and outside version control.

```sh
qremediate "$root" --save-plan "$out/plan.json"
```

If no proposal is available, no plan is written. Otherwise run the following after a successful save.

```sh
qremediate "$root" --review-plan "$out/plan.json"
```

Review each change against the rollout plan and record the displayed digest separately. A detector check cannot establish application compatibility. Report any work still requiring manual review. Stop before approval, application or publication.
