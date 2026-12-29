# qScan for VS Code

Open a trusted local project. Look in **Problems** for the qScan rule ID, severity, confidence, and migration guidance. The extension bundles the scanner and runs locally. It makes no network requests, invokes no external programs, and writes no source files.

- **qScan · Scan Current File** reads the active editor buffer, including unsaved edits.
- **qScan · Scan Workspace** scans saved files in each local root on demand with cancellation. The qScan output channel lists coverage and inventory. Unsaved buffers take priority in Problems.
- **qScan · Show Cryptographic Inventory** opens a searchable list from the last explicit scan. Select an entry to open its first location.
- **qScan · Clear Diagnostics** cancels pending work and clears results.

Settings include `qscan.live` for automatic open, edit and save checks, `qscan.minimumSeverity` for the Problems threshold and `qscan.exclude` for workspace scan exclusions. Live checks inspect open local files separately from workspace exclusions. Source buffers have a 512 KiB limit. Workspace scans allow 10,000 files and 64 MiB per root and use the core manifest size policy. A cancelled or over-budget scan keeps the previous completed results.

The extension uses built-in detectors only. Project-supplied plugins and commands are never loaded. Inventory is lexical evidence and requires review.
