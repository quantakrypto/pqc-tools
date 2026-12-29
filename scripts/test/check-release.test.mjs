import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { checkRelease } from "../check-release.mjs";

const read = (file) => readFileSync(new URL("../../" + file, import.meta.url), "utf8");
const version = JSON.parse(read("packages/core/package.json")).version;

test("release metadata agrees with and without the exact tag", () => {
  assert.equal(checkRelease(), version);
  assert.equal(checkRelease("v" + version), version);
  for (const tag of ["", version, "v" + version + "-test"])
    assert.throws(() => checkRelease(tag), /Release tag/);
});

test("rejects stale package versions, internal pins and workspace lock entries", () => {
  fails("package.json", (pkg) => (pkg.version = "0.0.0"));
  fails("package-lock.json", (lock) => (lock.version = "0.0.0"));
  fails("package-lock.json", (lock) => (lock.packages[""].version = "0.0.0"));
  fails("packages/action/package.json", (pkg) => (pkg.private = false));
  fails("packages/core/package.json", (pkg) => (pkg.private = true));
  fails(
    "packages/qscan/package.json",
    (pkg) => (pkg.repository.url = "https://example.invalid/fork"),
  );
  for (const dir of ["core", "action", "agent", "mcp", "sieve", "qprobe", "qscan"]) {
    fails("packages/" + dir + "/package.json", (pkg) => (pkg.version = "0.0.0"));
    fails("package-lock.json", (lock) => (lock.packages["packages/" + dir].version = "0.0.0"));
  }
  fails(
    "packages/qscan/package.json",
    (pkg) => (pkg.dependencies["@quantakrypto/core"] = "^" + version),
  );
  fails(
    "package-lock.json",
    (lock) => delete lock.packages["packages/qscan"].dependencies["@quantakrypto/core"],
  );
  fails("package-lock.json", (lock) => delete lock.packages["node_modules/@quantakrypto/core"]);
});

function fails(file, mutate) {
  const data = JSON.parse(read(file));
  mutate(data);
  assert.throws(
    () => checkRelease(undefined, (path) => (path === file ? JSON.stringify(data) : read(path))),
    (error) =>
      error.message.includes(
        file === "packages/core/package.json" && data.version !== version
          ? "package-lock.json packages/core"
          : file,
      ),
  );
}

test("runtime versions, both MCP versions, registry identity and latest changelog release are required", () => {
  for (const file of [
    "packages/core/src/version.ts",
    "packages/qprobe/src/version.ts",
    "CHANGELOG.md",
  ]) {
    assert.throws(
      () =>
        checkRelease(undefined, (path) =>
          path === file ? read(path).replaceAll(version, "0.0.0") : read(path),
        ),
      (error) => error.message.includes(file),
    );
  }
  fails("packages/mcp/server.json", (server) => (server.version = "0.0.0"));
  fails("packages/mcp/server.json", (server) => (server.packages[0].version = "0.0.0"));
  fails("packages/mcp/server.json", (server) => (server.packages[0].identifier = "other"));
  fails("packages/mcp/server.json", (server) => (server.name = "other"));
});

test("all built CLIs report the same version without starting operational work", () => {
  for (const [bin, entry] of Object.entries({
    qscan: "qscan/dist/cli.js",
    qremediate: "qscan/dist/remediate-bin.js",
    qprobe: "qprobe/dist/cli.js",
    sieve: "sieve/dist/cli.js",
  })) {
    const path = fileURLToPath(new URL("../../packages/" + entry, import.meta.url));
    const output = execFileSync(process.execPath, [path, "--version"], {
      encoding: "utf8",
      timeout: 10000,
    });
    assert.equal(output.trim(), bin + " " + version);
  }
});
