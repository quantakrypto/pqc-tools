// Verify prerequisites without printing credentials or making a registry request.
// npm checks each package's publisher relationship during the actual publish.
import { execFileSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

export function checkNpmPublisher(version, env) {
  const [major, minor, patch] = version.split(".").map(Number);
  if (
    !/^\d+\.\d+\.\d+$/.test(version) ||
    major < 11 ||
    (major === 11 && (minor < 5 || (minor === 5 && patch < 1)))
  )
    throw new Error("npm trusted publishing requires npm 11.5.1 or newer");
  if (!env.ACTIONS_ID_TOKEN_REQUEST_URL || !env.ACTIONS_ID_TOKEN_REQUEST_TOKEN)
    throw new Error("GitHub OIDC is unavailable. Check id-token: write on the publish job.");
  if (env.NODE_AUTH_TOKEN || env.NPM_TOKEN || env.NPM_ID_TOKEN)
    throw new Error("Remove injected npm credentials from the trusted publishing job.");
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const version = execFileSync("npm", ["--version"], { encoding: "utf8" }).trim();
  checkNpmPublisher(version, process.env);
  console.log("GitHub OIDC available with npm " + version);
}
