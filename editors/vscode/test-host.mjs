import { mkdtemp, mkdir, writeFile, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
const here = fileURLToPath(new URL(".", import.meta.url));
const root = await mkdtemp(join(tmpdir(), "qscan-editor-"));
const fixture = join(root, "fixture");
try {
  await mkdir(fixture);
  await writeFile(
    join(fixture, "qscan-fixture.ts"),
    "crypto.createECDH('prime256v1'); // TEST_MARKER\n",
  );
  const { stdout, stderr } = await promisify(execFile)(
    process.env.VSCODE_CLI ?? "code",
    [
      "--new-window",
      "--wait",
      "--disable-extensions",
      "--disable-workspace-trust",
      "--skip-welcome",
      "--skip-release-notes",
      "--disable-telemetry",
      "--user-data-dir",
      join(root, "profile"),
      "--extensions-dir",
      join(root, "extensions"),
      `--extensionDevelopmentPath=${join(here, "dist")}`,
      `--extensionTestsPath=${join(here, "host-test.cjs")}`,
      fixture,
    ],
    { timeout: 90000 },
  );
  if (!stdout && stderr) console.error(stderr);
  console.log(await readFile(join(fixture, "passed.txt"), "utf8"));
} finally {
  await rm(root, { recursive: true, force: true, maxRetries: 4 });
}
