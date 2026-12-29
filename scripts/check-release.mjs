#!/usr/bin/env node
/** Validate release metadata directly from the checkout, before build or publish. */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const workspaces = ["core", "agent", "qprobe", "qscan", "sieve", "mcp", "action"];
const read = (file) => readFileSync(new URL("../" + file, import.meta.url), "utf8");

export function checkRelease(tag, load = read) {
  const json = (file) => JSON.parse(load(file));
  const version = json("packages/core/package.json").version;
  if (typeof version !== "string" || !/^(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}$/.test(version))
    throw new Error("Invalid stable release version in packages/core/package.json");
  function check(field, actual, expected = version) {
    if (actual !== expected) throw new Error(`${field} expected ${expected}, found ${actual}`);
  }
  if (tag !== undefined) check("Release tag", tag, "v" + version);

  const lockfile = json("package-lock.json");
  const lock = lockfile.packages;
  for (const dir of workspaces) {
    const path = "packages/" + dir;
    const file = path + "/package.json";
    const pkg = json(file);
    const entry = lock[path];
    const label = "package-lock.json " + path;
    check(file + " name", pkg.name, "@quantakrypto/" + dir);
    check(file + " publication", Boolean(pkg.private), dir === "action");
    if (!pkg.private)
      check(
        file + " repository.url",
        pkg.repository?.url,
        "git+https://github.com/quantakrypto/pqc-tools.git",
      );
    check(file, pkg.version);
    check(label, entry?.version);
    check(label + " name", entry.name, pkg.name);
    const link = lock["node_modules/" + pkg.name];
    check(label + " link", link?.link, true);
    check(label + " target", link.resolved, path);
    for (const field of [
      "dependencies",
      "optionalDependencies",
      "peerDependencies",
      "devDependencies",
    ]) {
      const pins = { ...pkg[field], ...entry[field] };
      for (const name of Object.keys(pins)) {
        if (!name.startsWith("@quantakrypto/")) continue;
        check(`${file} ${field}.${name}`, pkg[field]?.[name]);
        check(`${label} ${field}.${name}`, entry[field]?.[name]);
      }
    }
    if (dir === "core" || dir === "qprobe") {
      const source = path + "/src/version.ts";
      check(source, load(source).match(/^export const VERSION = ["']([^"']+)["'];?$/m)?.[1]);
    }
    if (dir === "mcp") {
      const registry = path + "/server.json";
      const server = json(registry);
      check(registry, server.version);
      if (!pkg.mcpName) throw new Error("Missing mcpName in " + file);
      check(registry + " name", server.name, pkg.mcpName);
      const npm = server.packages.filter(
        (p) => p.registryType === "npm" && p.identifier === pkg.name,
      );
      check(registry + " npm entries", npm.length, 1);
      check(registry + " npm version", npm[0].version);
    }
  }
  check("package.json", json("package.json").version);
  check("package-lock.json version", lockfile.version);
  check("package-lock.json root", lock[""]?.version);
  const heading = load("CHANGELOG.md").match(/^## \[(\d[^\]]*)\] - \d{4}-\d{2}-\d{2}$/m);
  check("CHANGELOG.md latest release", heading?.[1]);
  return version;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length > 3) throw new Error("Usage: node scripts/check-release.mjs [vX.Y.Z]");
    console.log(`Release metadata matches v${checkRelease(process.argv[2])}`);
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
