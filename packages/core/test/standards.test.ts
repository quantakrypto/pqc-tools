/**
 * Standards-drift guard. The scanner's recommendations must track the published
 * NIST / CNSA / IETF standards; `standards.ts` is the dated source of truth and
 * these tests fail the build if the runtime constants drift from it. This is the
 * enforcement half of the quarterly standards-currency cadence
 * (docs/standards/pqc-standards.md).
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  MANDATES,
  PQC_STANDARDS,
  PQC_TRANSITION_NOTE,
  STATEFUL_HBS_NOTE,
  TIER_PARAMS,
} from "../src/index.js";
import { standardsReviewStatus } from "../src/standards.js";

test("CNSA tier params in remediation match the standards source of truth", () => {
  // If someone changes a tier target in remediation.ts (or the manifest) without
  // the other, this fails — the two can never silently diverge.
  assert.equal(TIER_PARAMS["category-3"].kem, PQC_STANDARDS.cnsa.category3.kem);
  assert.equal(TIER_PARAMS["category-3"].signature, PQC_STANDARDS.cnsa.category3.signature);
  assert.equal(TIER_PARAMS["category-5"].kem, PQC_STANDARDS.cnsa.category5.kem);
  assert.equal(TIER_PARAMS["category-5"].signature, PQC_STANDARDS.cnsa.category5.signature);
});

test("the transition note surfaces the manifest's IR 8547 timeline + emerging algos", () => {
  const t = PQC_STANDARDS.transitionTimeline;
  assert.match(PQC_TRANSITION_NOTE, new RegExp(String(t.deprecateAfter)));
  assert.match(PQC_TRANSITION_NOTE, new RegExp(String(t.disallowAfter)));
  assert.match(PQC_TRANSITION_NOTE, /IR 8547/);
  // Each emerging algorithm the manifest tracks is named in the note the tool
  // shows users, so the note can't quietly fall behind the manifest.
  for (const name of ["HQC", "FN-DSA", "X-Wing"]) {
    assert.ok(
      PQC_STANDARDS.emerging.some((e) => e.summary.includes(name)),
      `manifest tracks ${name}`,
    );
    assert.match(PQC_TRANSITION_NOTE, new RegExp(name.replace(/[.*+?^${}()|[\]\\-]/g, "\\$&")));
  }
});

test("the stateful-HBS note cites the manifest's SP 800-208 source", () => {
  assert.match(PQC_STANDARDS.statefulHbs.source, /SP 800-208/);
  assert.match(STATEFUL_HBS_NOTE, /SP 800-208/);
});

test("review dates are well-formed and ordered, and match the stated interval", () => {
  const iso = /^\d{4}-\d{2}-\d{2}$/;
  assert.match(PQC_STANDARDS.lastReviewed, iso);
  assert.match(PQC_STANDARDS.nextReview, iso);
  const last = Date.parse(`${PQC_STANDARDS.lastReviewed}T00:00:00Z`);
  const next = Date.parse(`${PQC_STANDARDS.nextReview}T00:00:00Z`);
  assert.ok(Number.isFinite(last) && Number.isFinite(next), "dates parse");
  assert.ok(next > last, "nextReview is after lastReviewed");
  // The gap should be ~reviewIntervalMonths (allow ±5 days of month-length slop).
  const months = (next - last) / (86_400_000 * 30.44);
  assert.ok(
    Math.abs(months - PQC_STANDARDS.reviewIntervalMonths) < 0.2,
    `gap (~${months.toFixed(1)}mo) matches reviewIntervalMonths (${PQC_STANDARDS.reviewIntervalMonths})`,
  );
  // Every citation carries a source + an asOf month.
  const cites = [
    PQC_STANDARDS.fips.mlKem,
    PQC_STANDARDS.fips.mlDsa,
    PQC_STANDARDS.fips.slhDsa,
    PQC_STANDARDS.statefulHbs,
    PQC_STANDARDS.cnsa,
    PQC_STANDARDS.cnsaTimeline,
    PQC_STANDARDS.transitionTimeline,
    ...PQC_STANDARDS.emerging,
    ...PQC_STANDARDS.hybrids,
  ];
  for (const c of cites) {
    assert.ok(c.source.length > 0, "citation has a source");
    assert.match(c.asOf, /^\d{4}-\d{2}$/, `asOf is YYYY-MM (${c.source})`);
  }
});

test("mandate deadlines derive from each regime's own standards timeline", () => {
  // The mandate catalog (mandates.ts) must never restate deadline years by hand:
  // each regime's clause dates derive from its OWN dated timeline in
  // PQC_STANDARDS, with the documented boundary "after <year>" = effective the
  // LAST day of that year (`YYYY-12-31`). nist-ir-8547 uses transitionTimeline
  // (2035 disallow); cnsa-2.0 uses cnsaTimeline (2031 disallow — CNSA's own
  // general exclusive-use milestone). If a quarterly review moves a timeline and
  // the mandates don't follow, this fails.
  const timelineFor: Record<string, { deprecateAfter: number; disallowAfter: number }> = {
    "cnsa-2.0": PQC_STANDARDS.cnsaTimeline,
    "nist-ir-8547": PQC_STANDARDS.transitionTimeline,
  };
  for (const mandate of Object.values(MANDATES)) {
    const t = timelineFor[mandate.id];
    assert.ok(t, `${mandate.id} has a known source timeline`);
    const deprecate = mandate.rules.filter((r) => r.tier === "deprecate");
    const disallow = mandate.rules.filter((r) => r.tier === "disallow");
    assert.ok(deprecate.length > 0, `${mandate.id} has a deprecate clause`);
    assert.ok(disallow.length > 0, `${mandate.id} has a disallow clause`);
    for (const r of deprecate) {
      assert.equal(r.effective, `${t.deprecateAfter}-12-31`, `${mandate.id}: ${r.clause}`);
      // The clause prose names the same year (no stale text).
      assert.match(r.clause, new RegExp(String(t.deprecateAfter)));
    }
    for (const r of disallow) {
      assert.equal(r.effective, `${t.disallowAfter}-12-31`, `${mandate.id}: ${r.clause}`);
      assert.match(r.clause, new RegExp(String(t.disallowAfter)));
    }
  }
  // The two regimes carry DIFFERENT disallow years — the whole point of the change.
  assert.notEqual(
    PQC_STANDARDS.cnsaTimeline.disallowAfter,
    PQC_STANDARDS.transitionTimeline.disallowAfter,
  );
});

test("standardsReviewStatus is deterministic around nextReview", () => {
  const next = Date.parse(PQC_STANDARDS.nextReview);
  // The day before nextReview: not due, 1 day out.
  const before = standardsReviewStatus(new Date(next - 12 * 3_600_000));
  assert.equal(before.due, false);
  assert.equal(before.daysUntil, 1);
  // On nextReview: due.
  const on = standardsReviewStatus(new Date(next));
  assert.equal(on.due, true);
  assert.equal(on.daysUntil, 0);
  // Past nextReview: due and overdue (negative days).
  const after = standardsReviewStatus(new Date(next + 86_400_000));
  assert.equal(after.due, true);
  assert.ok(after.daysUntil < 0);
});
