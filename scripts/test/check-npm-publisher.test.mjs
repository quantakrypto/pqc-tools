import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { checkNpmPublisher } from "../check-npm-publisher.mjs";

const oidc = {
  ACTIONS_ID_TOKEN_REQUEST_URL: "https://example.invalid",
  ACTIONS_ID_TOKEN_REQUEST_TOKEN: "fixture",
};

test("trusted publishing requires a supported npm, GitHub OIDC and no static token", () => {
  for (const version of ["11.5.1", "11.6.0", "12.0.0"]) checkNpmPublisher(version, oidc);
  for (const version of ["10.99.9", "11.4.9", "11.5.0", "11.5.1-rc.0", "bad"])
    assert.throws(() => checkNpmPublisher(version, oidc), /11\.5\.1/);
  for (const key of Object.keys(oidc))
    assert.throws(() => checkNpmPublisher("11.5.1", { ...oidc, [key]: "" }), /OIDC/);
  for (const key of ["NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_ID_TOKEN"])
    assert.throws(() => checkNpmPublisher("11.5.1", { ...oidc, [key]: "fixture" }), /injected/);
});

test("npm authorization is isolated from build and Action tag writes", () => {
  const workflow = readFileSync(
    new URL("../../.github/workflows/release.yml", import.meta.url),
    "utf8",
  );
  const [build, rest] = workflow.split("\n  publish:\n");
  const [publish, after] = rest.split("\n  move-action-tags:\n");
  const tags = after.split("\n  mirror:\n")[0];
  assert.doesNotMatch(workflow, /NPM_TOKEN|NODE_AUTH_TOKEN|registry-url:|_authToken/);
  assert.doesNotMatch(build, /^\s+id-token: write/m);
  assert.match(build, /check-release\.mjs "\$GITHUB_REF_NAME"/);
  assert.match(publish, /needs: build-test/);
  assert.match(
    publish,
    /github.event_name == 'release' \|\| github.event.inputs.confirm == 'publish'/,
  );
  assert.match(publish, /contents: read\s+id-token: write/);
  assert.match(publish, /node-version: 24\s+package-manager-cache: false/);
  assert.match(
    publish,
    /check-npm-publisher\.mjs[\s\S]+npm view[\s\S]+npm publish --workspace[\s\S]+--provenance[\s\S]+--prefer-online/,
  );
  assert.match(tags, /needs: publish\s+if: .*github.event_name == 'release'/);
  assert.match(tags, /contents: write/);
  assert.doesNotMatch(tags, /id-token: write/);
});
