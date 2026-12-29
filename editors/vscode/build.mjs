import { build } from "esbuild";
import { copyFile, mkdir } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

const here = fileURLToPath(new URL(".", import.meta.url));
await mkdir(`${here}dist`, { recursive: true });
for (const file of ["package.json", "README.md", "../../LICENSE"]) {
  await copyFile(`${here}${file}`, `${here}dist/${file.split("/").at(-1)}`);
}
const core = resolve(here, "../../packages/core/dist/index.js");
const result = await build({
  absWorkingDir: here,
  entryPoints: ["extension.mjs"],
  outfile: "dist/extension.cjs",
  platform: "node",
  target: "node20",
  bundle: true,
  external: ["vscode"],
  format: "cjs",
  metafile: true,
  plugins: [
    {
      name: "qscan-core-exports",
      setup(builder) {
        // Only initialize core exports used by the offline editor. The barrel
        // also re-exports optional command adapters.
        builder.onResolve({ filter: /^\.\// }, (args) =>
          args.importer === core
            ? { path: resolve(args.resolveDir, args.path), sideEffects: false }
            : undefined,
        );
      },
    },
  ],
  logOverride: { "empty-import-meta": "silent" },
});
const blocked = /^(?:node:)?(?:child_process|http|https|http2|net|tls|dgram|worker_threads)$/;
for (const output of Object.values(result.metafile.outputs)) {
  for (const dep of output.imports)
    if (blocked.test(dep.path)) throw new Error(`Unexpected editor runtime import ${dep.path}`);
}
