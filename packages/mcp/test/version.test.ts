import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { SERVER_VERSION } from "../src/index.js";

test("MCP server and registry entry match the npm release", async () => {
  const pkg = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  const registry = JSON.parse(await readFile(new URL("../server.json", import.meta.url), "utf8"));
  const npm = registry.packages.find(
    (entry: { registryType: string; identifier: string }) =>
      entry.registryType === "npm" && entry.identifier === pkg.name,
  );
  assert.equal(SERVER_VERSION, pkg.version);
  assert.equal(registry.name, pkg.mcpName);
  assert.equal(registry.version, pkg.version);
  assert.equal(npm?.version, pkg.version);
});
