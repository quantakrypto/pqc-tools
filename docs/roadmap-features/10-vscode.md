# 10. VS Code extension

Build the monorepo with `npm ci` and `npm run build`, then run `npm run package:vscode` using Node 24. The packaging command uses a pinned packaging CLI and writes `editors/vscode/qscan.vsix`. Choose **Extensions → Install from VSIX** to install it. See the [extension guide](../../editors/vscode/README.md) for the commands, limits and trust model. Each package contains the manifest, bundled scanner, README and license. No marketplace publication is required.

## Audit

The extension requires a trusted local workspace. It uses the scanner directly, honors its severity order and converts one-based positions to editor coordinates. It publishes only selected diagnostic fields and drops source snippets. The build checks the bundle for unexpected network, subprocess and worker imports. It runs without an installed CLI, a key or a background service.

Run `node --test scripts/test/vscode.test.mjs` to check metadata, coordinates, severity, redaction and skipped buffers. After `npm run build:vscode` run `node editors/vscode/test-host.mjs` with `code` on PATH or set `VSCODE_CLI` to its absolute path. The host test uses a new temporary folder and profile. It loads the generated extension in VS Code, verifies file and workspace diagnostics, replaces a buffer without saving, verifies the workspace scan preserves the edit, then reverts and clears diagnostics. Workspace inventory reflects saved files and remains a snapshot until the next explicit scan.
