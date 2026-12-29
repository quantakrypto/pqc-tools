/**
 * Tests for the reporters: SARIF shape validity, JSON structure, the human
 * summary (with/without colour), and remediationFor coverage.
 */
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  toSarif,
  toJson,
  formatSummary,
  remediationFor,
  buildInventory,
  buildReadinessReport,
  verifyReadinessReport,
  defaultRegistry,
  evaluateMandates,
  fingerprintFinding,
  VERSION,
} from "../src/index.js";
import type { AlgorithmFamily, Finding, ScanResult } from "../src/index.js";

function sampleResult(): ScanResult {
  const findings: Finding[] = [
    {
      ruleId: "node-crypto-ecdh",
      title: "ECDH key exchange",
      category: "key-exchange",
      severity: "high",
      confidence: "high",
      algorithm: "ECDH",
      hndl: true,
      message: "ECDH is broken by Shor's algorithm.",
      remediation: "hybrid X25519MLKEM768 (ML-KEM-768)",
      location: { file: "src/a.ts", line: 12, column: 3, snippet: "crypto.createECDH('p256')" },
    },
    {
      ruleId: "pem-certificate",
      title: "X.509 certificate (PEM)",
      category: "certificate",
      severity: "low",
      confidence: "high",
      algorithm: "unknown",
      hndl: false,
      message: "Embedded X.509 certificate.",
      location: { file: "cert.pem", line: 1 },
    },
  ];
  return {
    root: ".",
    findings,
    filesScanned: 2,
    inventory: buildInventory(findings),
    startedAt: "2024-01-01T00:00:00.000Z",
    finishedAt: "2024-01-01T00:00:01.000Z",
    toolVersion: VERSION,
  };
}

test("toSarif produces a valid 2.1.0 log shape", () => {
  const log = toSarif(sampleResult());
  assert.ok(typeof log.$schema === "string" && log.$schema.length > 0);
  assert.equal(log.version, "2.1.0");
  assert.equal(log.runs.length, 1);

  const run = log.runs[0] as Record<string, any>;
  assert.equal(run.tool.driver.name, "qScan");
  assert.ok(typeof run.tool.driver.informationUri === "string");
  assert.equal(run.tool.driver.version, VERSION);
  assert.ok(Array.isArray(run.tool.driver.rules));
  // Two distinct ruleIds → two rules.
  assert.equal(run.tool.driver.rules.length, 2);

  assert.equal(run.results.length, 2);
  const first = run.results[0];
  assert.equal(first.ruleId, "node-crypto-ecdh");
  assert.equal(first.level, "error"); // high → error
  assert.ok(typeof first.message.text === "string");
  const region = first.locations[0].physicalLocation.region;
  assert.equal(first.locations[0].physicalLocation.artifactLocation.uri, "src/a.ts");
  assert.equal(region.startLine, 12);
  assert.equal(region.startColumn, 3);

  // low severity → note
  const cert = run.results.find((r: any) => r.ruleId === "pem-certificate");
  assert.equal(cert.level, "note");
});

test("toSarif attaches a stable, line-insensitive partialFingerprints to each result", () => {
  const run = toSarif(sampleResult()).runs[0] as Record<string, any>;
  for (const res of run.results) {
    const fp = res.partialFingerprints?.["quantakrypto/v1"];
    assert.match(fp, /^[0-9a-f]{64}$/, "each result carries a sha256 fingerprint");
  }
  // The fingerprint is line-INSENSITIVE: the same finding moved to another line
  // (same rule/file/snippet) keeps its identity, so GitHub won't re-alert it.
  const base: Finding = {
    ruleId: "node-crypto-ecdh",
    title: "ECDH key exchange",
    category: "key-exchange",
    severity: "high",
    confidence: "high",
    algorithm: "ECDH",
    hndl: true,
    message: "ECDH is broken by Shor's algorithm.",
    location: { file: "src/x.ts", line: 5, snippet: "createECDH('secp256k1')" },
  };
  const moved: Finding = { ...base, location: { ...base.location, line: 999 } };
  const fpOf = (f: Finding) =>
    (toSarif({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) }).runs[0] as any)
      .results[0].partialFingerprints["quantakrypto/v1"];
  assert.equal(fpOf(base), fpOf(moved), "fingerprint survives a line move");
});

test("toSarif with a catalog advertises rules that did not fire", () => {
  const catalog = defaultRegistry.ruleCatalog();
  const log = toSarif(sampleResult(), { catalog });
  const run = log.runs[0] as Record<string, any>;
  const rules = run.tool.driver.rules as Array<{ id: string; ruleIndex?: number }>;

  // Every catalog rule is advertised, even ones with no finding in this run.
  assert.equal(rules.length, catalog.length, "one SARIF rule per catalog rule");
  const ruleIds = new Set(rules.map((r) => r.id));
  assert.ok(ruleIds.has("node-crypto-keygen"), "a non-fired rule is present");
  assert.ok(ruleIds.has("node-crypto-ecdh"), "a fired rule is present");

  // Results still index into the correct rule.
  const first = run.results[0];
  assert.equal(rules[first.ruleIndex].id, first.ruleId);
});

test("toSarif appends non-catalog ruleIds (e.g. dep-vulnerable) after the catalog", () => {
  const dep: Finding = {
    ruleId: "dep-vulnerable",
    title: "Vulnerable dependency",
    category: "dependency",
    severity: "high",
    confidence: "high",
    algorithm: "RSA",
    hndl: true,
    message: "openssl-style dep",
    location: { file: "package.json", line: 3 },
  };
  const result: ScanResult = {
    ...sampleResult(),
    findings: [dep],
    inventory: buildInventory([dep]),
  };
  const catalog = defaultRegistry.ruleCatalog();
  const run = toSarif(result, { catalog }).runs[0] as Record<string, any>;
  const rules = run.tool.driver.rules as Array<{ id: string }>;
  assert.equal(rules.length, catalog.length + 1, "dep-vulnerable appended beyond the catalog");
  const depResult = run.results[0];
  assert.equal(rules[depResult.ruleIndex].id, "dep-vulnerable");
});

test("toSarif level mapping covers error/warning/note", () => {
  const mk = (severity: Finding["severity"]): ScanResult => {
    const f: Finding = {
      ruleId: `r-${severity}`,
      title: "t",
      category: "signature",
      severity,
      confidence: "high",
      hndl: false,
      message: "m",
      location: { file: "a.ts", line: 1 },
    };
    return { ...sampleResult(), findings: [f], inventory: buildInventory([f]) };
  };
  const lvl = (r: ScanResult) => (toSarif(r).runs[0] as any).results[0].level;
  assert.equal(lvl(mk("critical")), "error");
  assert.equal(lvl(mk("high")), "error");
  assert.equal(lvl(mk("medium")), "warning");
  assert.equal(lvl(mk("low")), "note");
  assert.equal(lvl(mk("info")), "note");
});

test("toSarif maps CWE into rule properties, result taxa, and run taxonomies", () => {
  const f: Finding = {
    ruleId: "node-crypto-ecdh",
    title: "ECDH",
    category: "key-exchange",
    severity: "high",
    confidence: "high",
    algorithm: "ECDH",
    hndl: true,
    message: "m",
    cwe: "CWE-327",
    location: { file: "a.ts", line: 1 },
  };
  const log = toSarif({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) });
  const run = log.runs[0] as Record<string, any>;

  // rules[].properties carries the CWE + security-severity.
  assert.equal(run.tool.driver.rules[0].properties.cwe, "CWE-327");
  assert.ok(run.tool.driver.rules[0].properties.tags.includes("CWE-327"));

  // results[].taxa references the CWE taxon.
  // A result's taxa[] holds reportingDescriptorReference objects DIRECTLY.
  // This assertion previously expected a `target` wrapper, which is the shape of
  // a relationship rather than a reference — so the test agreed with the bug and
  // GitHub rejected every SARIF we produced.
  assert.equal(run.results[0].taxa[0].id, "CWE-327");
  assert.equal(run.results[0].taxa[0].toolComponent.name, "CWE");
  assert.equal(run.results[0].taxa[0].target, undefined);
  assert.equal(run.results[0].properties.cwe, "CWE-327");

  // run.taxonomies declares the CWE taxonomy component.
  assert.ok(Array.isArray(run.taxonomies));
  assert.equal(run.taxonomies[0].name, "CWE");
  assert.equal(run.taxonomies[0].taxa[0].id, "CWE-327");
});

test("toSarif omits taxonomies when no finding has a CWE", () => {
  const f: Finding = {
    ruleId: "r",
    title: "t",
    category: "signature",
    severity: "low",
    confidence: "high",
    hndl: false,
    message: "m",
    location: { file: "a.ts", line: 1 },
  };
  const run = toSarif({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) })
    .runs[0] as Record<string, any>;
  assert.equal(run.taxonomies, undefined);
});

test("toJson includes the cwe field", () => {
  const f: Finding = {
    ruleId: "r",
    title: "t",
    category: "signature",
    severity: "high",
    confidence: "high",
    hndl: false,
    message: "m",
    cwe: "CWE-327",
    location: { file: "a.ts", line: 1 },
  };
  const json = toJson({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) });
  const findings = json.findings as Array<Record<string, unknown>>;
  assert.equal(findings[0].cwe, "CWE-327");
});

test("toJson returns a clean structured object", () => {
  const json = toJson(sampleResult());
  assert.equal(json.toolVersion, VERSION);
  assert.equal(json.filesScanned, 2);
  assert.ok(Array.isArray(json.findings));
  const inv = json.inventory as Record<string, unknown>;
  assert.ok(typeof inv.readinessScore === "number");
  // Round-trips through JSON without throwing.
  assert.doesNotThrow(() => JSON.parse(JSON.stringify(json)));
});

test("toJson stamps a stable fingerprint on every finding", () => {
  const json = toJson(sampleResult());
  const findings = json.findings as Array<Record<string, unknown>>;
  for (const f of findings) {
    assert.match(
      f.fingerprint as string,
      /^[0-9a-f]{64}$/,
      "each JSON finding carries a sha256 fingerprint",
    );
  }
});

test("toJson fingerprint is line-INSENSITIVE (a line move does not change it)", () => {
  const base: Finding = {
    ruleId: "node-crypto-ecdh",
    title: "ECDH key exchange",
    category: "key-exchange",
    severity: "high",
    confidence: "high",
    algorithm: "ECDH",
    hndl: true,
    message: "ECDH is broken by Shor's algorithm.",
    location: { file: "src/x.ts", line: 5, snippet: "createECDH('secp256k1')" },
  };
  // Same rule/path/snippet, only the line (and column) shifted.
  const moved: Finding = {
    ...base,
    location: { ...base.location, line: 999, column: 40 },
  };
  const fpOf = (f: Finding) =>
    (
      toJson({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) })
        .findings as Array<Record<string, unknown>>
    )[0].fingerprint as string;
  assert.equal(fpOf(base), fpOf(moved), "fingerprint survives a line move");
});

test("toJson fingerprint differs across rule, path, and context", () => {
  const base: Finding = {
    ruleId: "node-crypto-ecdh",
    title: "ECDH key exchange",
    category: "key-exchange",
    severity: "high",
    confidence: "high",
    algorithm: "ECDH",
    hndl: true,
    message: "ECDH is broken by Shor's algorithm.",
    location: { file: "src/x.ts", line: 5, snippet: "createECDH('secp256k1')" },
  };
  const fpOf = (f: Finding) =>
    (
      toJson({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) })
        .findings as Array<Record<string, unknown>>
    )[0].fingerprint as string;

  const otherRule: Finding = { ...base, ruleId: "node-crypto-rsa" };
  const otherPath: Finding = { ...base, location: { ...base.location, file: "src/y.ts" } };
  const otherContext: Finding = {
    ...base,
    location: { ...base.location, snippet: "createECDH('prime256v1')" },
  };

  const fp = fpOf(base);
  assert.notEqual(fpOf(otherRule), fp, "different rule → different fingerprint");
  assert.notEqual(fpOf(otherPath), fp, "different path → different fingerprint");
  assert.notEqual(fpOf(otherContext), fp, "different context → different fingerprint");
});

test("toJson fingerprint falls back to rule+path when no context is available", () => {
  // No snippet: two findings that share rule+path collapse to one identity;
  // changing the path (still no snippet) splits them apart again.
  const noCtx: Finding = {
    ruleId: "dep-vulnerable",
    title: "Quantum-vulnerable dependency",
    category: "dependency",
    severity: "medium",
    confidence: "high",
    hndl: false,
    message: "m",
    location: { file: "package.json", line: 1 },
  };
  const fpOf = (f: Finding) =>
    (
      toJson({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) })
        .findings as Array<Record<string, unknown>>
    )[0].fingerprint as string;

  const sameNoLine: Finding = { ...noCtx, location: { ...noCtx.location, line: 42 } };
  const otherPath: Finding = {
    ...noCtx,
    location: { ...noCtx.location, file: "sub/package.json" },
  };
  assert.equal(fpOf(noCtx), fpOf(sameNoLine), "rule+path identity survives line moves");
  assert.notEqual(fpOf(noCtx), fpOf(otherPath), "rule+path still distinguishes different paths");
});

test("JSON fingerprint, SARIF partialFingerprints, and the baseline share one value", () => {
  const f = sampleResult().findings[0];
  const jsonFp = (
    toJson({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) }).findings as Array<
      Record<string, unknown>
    >
  )[0].fingerprint as string;
  const sarifFp = (
    toSarif({ ...sampleResult(), findings: [f], inventory: buildInventory([f]) }).runs[0] as any
  ).results[0].partialFingerprints["quantakrypto/v1"] as string;
  const baselineFp = fingerprintFinding(f);
  assert.equal(jsonFp, sarifFp, "JSON fingerprint equals SARIF partialFingerprint");
  assert.equal(jsonFp, baselineFp, "JSON fingerprint equals the baseline identity");
});

test("toJson fingerprint is stable regardless of snippet redaction", () => {
  const r = sampleResult();
  const fpOf = (json: Record<string, unknown>) =>
    (json.findings as Array<Record<string, unknown>>).map((f) => f.fingerprint as string);
  assert.deepEqual(
    fpOf(toJson(r)),
    fpOf(toJson(r, { redactSnippets: true })),
    "redacting the emitted snippet must not change identity",
  );
});

test("toJson carries a mandateMapping only when a mandate evaluation is supplied", () => {
  const r = sampleResult(); // first finding is ECDH — a mandate-prohibited family.
  const ev = evaluateMandates(r.findings, ["cnsa-2.0"], new Date("2026-01-01"));
  const withMandate = toJson(r, { mandate: ev });
  const mapping = withMandate.mandateMapping as Record<string, unknown>;
  assert.ok(mapping, "mandateMapping present when opts.mandate is set");
  assert.deepEqual(mapping.mandates, ["cnsa-2.0"]);
  assert.ok(Array.isArray(mapping.findings));
  // Absent by default so existing consumers see no shape change.
  assert.equal(toJson(r).mandateMapping, undefined);
});

test("toSarif carries the mandate evaluation under run.properties, alongside hndl", () => {
  const r = sampleResult();
  const ev = evaluateMandates(r.findings, ["cnsa-2.0"], new Date("2026-01-01"));
  const run = toSarif(r, { mandate: ev }).runs[0] as Record<string, any>;
  assert.ok(run.properties, "run.properties present when a mandate is supplied");
  assert.deepEqual(run.properties.mandate.mandates, ["cnsa-2.0"]);
  // No properties bag at all when neither hndl nor mandate is supplied.
  const bare = toSarif(r).runs[0] as Record<string, any>;
  assert.equal(bare.properties, undefined);
});

test("formatSummary is plain text by default and colours on request", () => {
  const plain = formatSummary(sampleResult());
  assert.ok(plain.includes("Readiness score"));
  assert.ok(plain.includes("ECDH key exchange"));
  assert.ok(!plain.includes("\x1b["), "no ANSI codes when color is off");

  const colored = formatSummary(sampleResult(), { color: true });
  assert.ok(colored.includes("\x1b["), "ANSI codes present when color is on");
});

test("formatSummary handles the clean (no findings) case", () => {
  const clean: ScanResult = { ...sampleResult(), findings: [], inventory: buildInventory([]) };
  const out = formatSummary(clean);
  assert.ok(out.includes("100/100"));
  assert.ok(/No classical asymmetric cryptography/.test(out));
});

test("redactSnippets drops every snippet from SARIF and JSON output", () => {
  const r = sampleResult(); // first finding carries a snippet.
  assert.ok(
    r.findings.some((f) => f.location.snippet),
    "fixture has at least one snippet to redact",
  );

  // SARIF: no region.snippet anywhere when redaction is on.
  const run = toSarif(r, { redactSnippets: true }).runs[0] as Record<string, any>;
  for (const res of run.results) {
    assert.equal(
      res.locations[0].physicalLocation.region.snippet,
      undefined,
      "SARIF snippet redacted",
    );
  }
  // …but present by default.
  const runDefault = toSarif(r).runs[0] as Record<string, any>;
  assert.ok(
    runDefault.results.some(
      (res: any) => res.locations[0].physicalLocation.region.snippet !== undefined,
    ),
    "snippet present without redaction",
  );

  // JSON: every finding's location.snippet is undefined when redaction is on.
  const json = toJson(r, { redactSnippets: true });
  for (const f of json.findings as Array<{ location: { snippet?: string } }>) {
    assert.equal(f.location.snippet, undefined, "JSON snippet redacted");
  }
  const jsonDefault = toJson(r);
  assert.ok(
    (jsonDefault.findings as Array<{ location: { snippet?: string } }>).some(
      (f) => f.location.snippet,
    ),
    "JSON snippet present without redaction",
  );
});

test("sensitive findings (key material) omit their snippet even with redaction off", () => {
  // A PEM private key + an SSH public key — the snippet IS the sensitive value.
  const pem: Finding = {
    ruleId: "pem-rsa-private-key",
    title: "RSA private key (PEM)",
    category: "certificate",
    severity: "critical",
    confidence: "high",
    algorithm: "RSA",
    hndl: true,
    sensitive: true,
    message: "Embedded RSA private key.",
    location: { file: "key.pem", line: 1, snippet: "-----BEGIN RSA PRIVATE KEY-----" },
  };
  const ssh: Finding = {
    ruleId: "ssh-public-key",
    title: "Classical SSH public key (ssh-rsa)",
    category: "certificate",
    severity: "low",
    confidence: "medium",
    algorithm: "RSA",
    hndl: false,
    sensitive: true,
    message: "SSH public key.",
    location: { file: "authorized_keys", line: 1, snippet: "ssh-rsa AAAAB3Nz... user@host" },
  };
  const r: ScanResult = {
    ...sampleResult(),
    findings: [pem, ssh],
    inventory: buildInventory([pem, ssh]),
  };

  // Redaction flag OFF — snippets must STILL be omitted for sensitive findings.
  const run = toSarif(r).runs[0] as Record<string, any>;
  for (const res of run.results) {
    assert.equal(
      res.locations[0].physicalLocation.region.snippet,
      undefined,
      "sensitive SARIF snippet always dropped",
    );
  }
  const json = toJson(r);
  for (const f of json.findings as Array<{ location: { snippet?: string } }>) {
    assert.equal(f.location.snippet, undefined, "sensitive JSON snippet always dropped");
  }
});

test("remediationFor covers every algorithm family", () => {
  const families: AlgorithmFamily[] = [
    "RSA",
    "ECDH",
    "ECDSA",
    "EdDSA",
    "DH",
    "DSA",
    "X25519",
    "X448",
    "ECIES",
    "unknown",
  ];
  for (const fam of families) {
    const r = remediationFor(fam);
    assert.ok(r, `remediation exists for ${fam}`);
    assert.equal(r.algorithm, fam);
    assert.ok(r.recommendation.length > 0);
    assert.ok(r.detail.length > 0);
  }
});

test("nested inventory locations stay redacted in JSON and evidence, including caller-supplied assets", () => {
  const result = sampleResult();
  const marker = "PRIVATE_FIXTURE_MARKER";
  const f = result.findings[0];
  f.sensitive = true;
  f.location.snippet = marker;
  result.inventory = buildInventory([f]);
  assert.equal(JSON.stringify(result.inventory).includes(marker), false);
  const example = result.inventory.assets![0].locations[0];
  assert.deepEqual(example, {
    file: f.location.file,
    line: f.location.line,
    column: f.location.column,
  });
  example.snippet = marker;
  const evidence = buildReadinessReport(result);
  assert.equal(verifyReadinessReport(JSON.parse(JSON.stringify(evidence))).valid, true);
  for (const report of [toJson(result), evidence, toSarif(result)]) {
    assert.equal(JSON.stringify(report).includes(marker), false);
  }
  f.sensitive = false;
  assert.equal(JSON.stringify(toJson(result, { redactSnippets: true })).includes(marker), false);
  assert.equal(example.snippet, marker);
});
