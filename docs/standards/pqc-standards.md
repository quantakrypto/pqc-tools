# PQC standards currency — source of truth & review cadence

The scanner uses a [dated standards snapshot](../../packages/core/src/standards.ts) for recommendations, mandate deadlines and review reminders. Review it every three months.

## Sources checked on December 29, 2026

- [NIST post-quantum standards](https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization) cover ML-KEM, ML-DSA and SLH-DSA in FIPS 203, 204 and 205. [NIST's PQC project](https://csrc.nist.gov/projects/post-quantum-cryptography) also tracks HQC and FN-DSA (Falcon) through standardization.
- [NIST SP 800-227, section 4.6](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf) describes approved approaches for multi-algorithm key establishment. The commercial profile recommends hybrids during transition where supported.
- [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) covers the approved stateful hash-based signature parameter sets for LMS/HSS and XMSS/XMSSMT.
- [NIST IR 8547, section 4](https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf) retains the general transition dates of 2030 for deprecation and 2035 for disallowance. Earlier deadlines can apply to specific systems.
- The [NSA CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF#page=18) describes the CNSSP 15 deadlines for national security systems. Subject to exceptions, unsupported equipment and services must be phased out by December 31, 2030 and general use is required by December 31, 2031. The scanner maps these dates to warning and failure gates. Its commercial tier uses ML-KEM-768 and ML-DSA-65. The CNSA profile uses ML-KEM-1024 and ML-DSA-87.
- [RFC 10024](https://datatracker.ietf.org/doc/rfc10024/) defines X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 for TLS 1.3. Check protocol approval separately for CNSA deployments. [X-Wing](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/) remains an Internet-Draft.

## How drift is caught (automatically)

- **Hard gate — the drift test.**
  [`packages/core/test/standards.test.ts`](../../packages/core/test/standards.test.ts)
  runs in CI (`npm test`) and **fails the build** if the runtime constants drift
  from the manifest: it asserts `remediation.TIER_PARAMS` equals the CNSA tiers,
  that `PQC_TRANSITION_NOTE` surfaces the IR 8547 timeline and every emerging
  algorithm, and that `STATEFUL_HBS_NOTE` cites SP 800-208. So a target can never
  change in code without the manifest (or vice-versa).

- **Calendar reminder — the cadence script.** `npm run standards:check`
  (`scripts/standards-check.mjs`) prints the review status and the list of sources
  to re-verify, and emits a `::warning::` annotation when `nextReview` has passed.
  It is **advisory** (never fails the build). `standardsReviewStatus(now)` is the
  pure predicate behind it.

## The quarterly review (runbook)

Do this on or before `nextReview`:

1. **Re-verify each source** in `PQC_STANDARDS` against its publication — run
   `npm run standards:check` for the checklist. Look for:
   - new or amended FIPS (e.g. FIPS 206 / FN-DSA finalization),
   - CNSA 2.0 tier or milestone changes,
   - HQC draft-FIPS / other backup-algorithm progress,
   - TLS/HPKE hybrid-group changes (IETF drafts → RFCs),
   - IR 8547 revisions and any date changes.
2. **Update `standards.ts`** — edit the affected facts and bump their `asOf`.
   If a recommendation target changes, update `remediation.ts`'s `TIER_PARAMS` /
   notes in the same commit (the drift test will otherwise fail).
3. **Roll the dates** — set `lastReviewed` to today and `nextReview` forward by
   `reviewIntervalMonths`.
4. **Run** `npm run build && npm test` — the drift test must stay green.
5. Note the review in the changelog.

> The point of the cadence isn't ceremony: it's that a stale recommendation in a
> security tool is a real defect, and this makes "are we current?" a checkable,
> dated question instead of an assumption.
