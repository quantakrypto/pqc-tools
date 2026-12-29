import { test } from "node:test";
import assert from "node:assert/strict";
import { buildInventory } from "@quantakrypto/core";
import { classifyTls } from "../src/classify.js";
import {
  assessProbe,
  toScanResult,
  toSarifReport,
  toCbomReport,
  toJsonReport,
} from "../src/report.js";
import type { RunResult } from "../src/index.js";
import type { Target } from "../src/target.js";

const target: Target = { host: "example.com", port: 443 };

function sampleRun(): RunResult {
  const tls = {
    protocol: "TLSv1.3",
    cipher: "TLS_AES_128_GCM_SHA256",
    kexGroup: "X25519",
    certKeyType: "RSA",
    certKeyBits: 2048,
  };
  const hybrid = { hybridSelected: false };
  const findings = classifyTls(target, tls, hybrid);
  return {
    probeComplete: true,
    reports: [{ target, mode: "tls", tls, hybrid, positives: [], findings }],
    findings,
    inventory: buildInventory(findings),
  };
}

const T0 = "2026-07-17T00:00:00.000Z";
const T1 = "2026-07-17T00:00:01.000Z";

test("qprobe emits SARIF 2.1.0 with a rule per finding (no registry needed)", () => {
  const run = sampleRun();
  const sarif = toSarifReport(run, T0, T1);
  assert.equal(sarif.version, "2.1.0");
  const driverRun = sarif.runs[0];
  assert.equal(driverRun.results.length, run.findings.length);
  const ruleIds = driverRun.tool.driver.rules.map((r) => (r as { id: string }).id);
  assert.ok(ruleIds.includes("qprobe-tls-classical-kex"));
});

test("qprobe emits a CycloneDX 1.6 CBOM with crypto-asset components", () => {
  const cbom = toCbomReport(sampleRun(), T0, T1);
  assert.equal(cbom.bomFormat, "CycloneDX");
  assert.equal(cbom.specVersion, "1.6");
  assert.ok(cbom.components.length > 0);
});

test("qprobe JSON report carries the shared inventory + per-endpoint detail", () => {
  const json = toJsonReport(sampleRun(), T0, T1) as {
    inventory?: { readinessScore?: number };
    endpoints?: unknown[];
  };
  assert.equal(typeof json.inventory?.readinessScore, "number");
  assert.equal(json.endpoints?.length, 1);
});

test("failed primary probe marks JSON readiness unknown instead of 100", () => {
  const run: RunResult = {
    probeComplete: false,
    reports: [
      {
        target,
        mode: "tls",
        tls: { error: "connection closed" },
        hybrid: { hybridSelected: false, error: "connection closed" },
        positives: [],
        findings: [],
      },
    ],
    findings: [],
    inventory: buildInventory([]),
  };
  const json = toJsonReport(run, T0, T1) as {
    probeComplete?: boolean;
    inventory?: { readinessScore?: number | null; readinessStatus?: string };
  };
  assert.equal(json.probeComplete, false);
  assert.equal(json.inventory?.readinessScore, null);
  assert.equal(json.inventory?.readinessStatus, "unknown");
});

test("a partial run keeps findings but cannot carry a numeric score", () => {
  const run = sampleRun();
  const other = {
    target,
    mode: "ssh" as const,
    ssh: { error: "connection closed", pqKexOffered: false },
    positives: [],
    findings: [],
  };
  const mixed = [...run.reports, other];
  const result = assessProbe(mixed, run.inventory);
  assert.equal(result.probeComplete, false);
  assert.equal(result.inventory.readinessScore, null);
  assert.equal(result.inventory.readinessStatus, "unknown");
  assert.equal(toScanResult({ ...run, reports: mixed }, T0, T1).inventory.readinessScore, null);
  assert.equal(
    toScanResult({ ...run, probeComplete: false }, T0, T1).inventory.readinessScore,
    null,
  );
  assert.equal(assessProbe([], run.inventory).probeComplete, false);
  assert.equal(assessProbe(run.reports, run.inventory).probeComplete, true);
  assert.equal(typeof run.inventory.readinessScore, "number");
});
