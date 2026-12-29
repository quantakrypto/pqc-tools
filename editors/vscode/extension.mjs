import * as vscode from "vscode";
import { basename } from "node:path";
import { scan, describeCoverage } from "@quantakrypto/core";
import { inspectText, maxFileBytes, problems, assetLabel } from "./model.mjs";

const { languages, workspace, window, commands, Uri, Range, Diagnostic, DiagnosticSeverity } =
  vscode;
const levels = {
  error: DiagnosticSeverity.Error,
  warning: DiagnosticSeverity.Warning,
  note: DiagnosticSeverity.Information,
};
function config() {
  return workspace.getConfiguration("qscan");
}
function threshold() {
  return config().get("minimumSeverity", "low");
}
function diagnostics(items, document) {
  return items.map((item) => {
    const range = new Range(item.line, item.column, item.line, item.column + 1);
    const diagnostic = new Diagnostic(
      document ? document.validateRange(range) : range,
      item.text,
      levels[item.level],
    );
    diagnostic.source = "qScan";
    diagnostic.code = item.ruleId;
    return diagnostic;
  });
}

export function activate(context) {
  const collection = languages.createDiagnosticCollection("qscan");
  const output = window.createOutputChannel("qScan");
  const pending = new Map();
  const saved = new Map();
  function restore(uri) {
    const previous = saved.get(key(uri));
    if (previous) collection.set(uri, previous);
    else collection.delete(uri);
  }
  let active;
  let inventory = [];
  const key = (uri) => uri.toString();
  function cancel(uri) {
    clearTimeout(pending.get(key(uri)));
    pending.delete(key(uri));
  }
  function clear() {
    active?.abort();
    for (const timer of pending.values()) clearTimeout(timer);
    pending.clear();
    saved.clear();
    inventory = [];
    output.clear();
    collection.clear();
  }
  function inspect(doc, explicit = false) {
    cancel(doc.uri);
    if (!workspace.isTrusted || doc.uri.scheme !== "file" || doc.isClosed) return;
    const uri = doc.uri;
    const relative = workspace.getWorkspaceFolder(uri)
      ? workspace.asRelativePath(uri, false)
      : basename(uri.fsPath);
    const result =
      doc.offsetAt(doc.lineAt(doc.lineCount - 1).range.end) > maxFileBytes
        ? undefined
        : inspectText(relative, doc.getText(), threshold());
    if (!result) {
      if (doc.isDirty) collection.delete(uri);
      else restore(uri);
      if (explicit)
        void window.showWarningMessage(
          "qScan skipped a binary, generated or large file (512 KiB limit).",
        );
      return;
    }
    const items = diagnostics(result.problems, doc);
    if (!doc.isDirty && saved.has(key(uri))) saved.set(key(uri), items);
    collection.set(uri, items);
    if (explicit) {
      inventory = assetItems(uri, result.assets, true);
      void window.setStatusBarMessage(
        `qScan · ${result.problems.length} problems · ${inventory.length} inventory entries`,
        4000,
      );
    }
  }
  function queue(doc, delay = 350) {
    if (!config().get("live", true) || doc.uri.scheme !== "file") return;
    cancel(doc.uri);
    pending.set(
      key(doc.uri),
      setTimeout(() => inspect(doc), delay),
    );
  }
  function assetItems(uri, assets, single = false) {
    return assets.map((a) => {
      const site = a.locations?.[0];
      return {
        label: assetLabel(a),
        description: `${a.posture} · ${a.count} matches`,
        detail:
          site && !single
            ? `${workspace.getWorkspaceFolder(uri)?.name ?? uri.fsPath}/${site.file}`
            : site?.file,
        uri: single ? uri : site && Uri.joinPath(uri, site.file),
        line: (site?.line ?? 1) - 1,
      };
    });
  }
  async function scanWorkspace() {
    const folders = workspace.workspaceFolders?.filter((f) => f.uri.scheme === "file");
    if (!workspace.isTrusted || !folders?.length) {
      void window.showWarningMessage("Open a trusted local workspace to scan.");
      return;
    }
    active?.abort();
    const controller = new globalThis.AbortController();
    active = controller;
    const versions = new Map(workspace.textDocuments.map((doc) => [key(doc.uri), doc.version]));
    await window.withProgress(
      { title: "qScan", location: vscode.ProgressLocation.Notification, cancellable: true },
      async (progress, token) => {
        const onCancel = token.onCancellationRequested(() => controller.abort());
        try {
          const entries = new Map();
          const assets = [];
          const lines = [];
          for (const folder of folders) {
            if (controller.signal.aborted) return;
            progress.report({ message: folder.name });
            const result = await scan({
              root: folder.uri.fsPath,
              signal: controller.signal,
              maxFileSize: maxFileBytes,
              maxFiles: 10000,
              maxBytes: 64 * 1024 * 1024,
              exclude: config().get("exclude", []),
            });
            if (controller.signal.aborted) return;
            for (const finding of result.findings) {
              const uri = Uri.joinPath(folder.uri, finding.location.file);
              if (workspace.getWorkspaceFolder(uri)?.uri.toString() !== folder.uri.toString())
                continue;
              if (!entries.has(key(uri))) entries.set(key(uri), [uri, []]);
              entries.get(key(uri))[1].push(finding);
            }
            assets.push(...assetItems(folder.uri, result.inventory.assets ?? []));
            lines.push(
              `${folder.name} · ${result.findings.length} findings · ${describeCoverage(result.coverage)}`,
            );
          }
          collection.clear();
          saved.clear();
          for (const [uri, findings] of entries.values()) {
            const items = diagnostics(problems(findings, threshold()));
            saved.set(key(uri), items);
            collection.set(uri, items);
          }
          // Unsaved buffers take precedence over the disk snapshot.
          for (const doc of workspace.textDocuments)
            if (
              (doc.isDirty || versions.get(key(doc.uri)) !== doc.version) &&
              workspace.getWorkspaceFolder(doc.uri)
            )
              inspect(doc);
          inventory = assets;
          output.clear();
          output.appendLine("Saved workspace inventory. Unsaved edits appear in Problems.");
          for (const line of lines) output.appendLine(line);
          for (const asset of assets) output.appendLine(`${asset.label} · ${asset.description}`);
          output.show(true);
        } catch (error) {
          if (!controller.signal.aborted)
            void window.showErrorMessage(
              error.name === "BudgetExceededError"
                ? "qScan reached its file or byte limit. Narrow the scan with qscan.exclude. Previous results retained."
                : "qScan could not finish. Previous results retained.",
            );
        } finally {
          onCancel.dispose();
          if (active === controller) active = undefined;
        }
      },
    );
  }
  function scanFile() {
    if (window.activeTextEditor) inspect(window.activeTextEditor.document, true);
    else void window.showInformationMessage("Open a local file to scan.");
  }
  async function showInventory() {
    if (!inventory.length) {
      void window.showInformationMessage(
        "No inventory entries. Run qScan on a file or workspace first.",
      );
      return;
    }
    const item = await window.showQuickPick(inventory, {
      title: "qScan · Last scan inventory",
      placeHolder: "Select an algorithm to open its first location",
      matchOnDetail: true,
    });
    if (item?.uri)
      await window.showTextDocument(item.uri, { selection: new Range(item.line, 0, item.line, 0) });
  }
  context.subscriptions.push(
    { dispose: clear },
    collection,
    output,
    commands.registerCommand("qscan.scanFile", scanFile),
    commands.registerCommand("qscan.scanWorkspace", scanWorkspace),
    commands.registerCommand("qscan.inventory", showInventory),
    commands.registerCommand("qscan.clear", clear),
    workspace.onDidOpenTextDocument((doc) => queue(doc, 0)),
    workspace.onDidChangeTextDocument((e) => queue(e.document)),
    workspace.onDidSaveTextDocument((doc) => queue(doc, 0)),
    workspace.onDidCloseTextDocument((doc) => {
      cancel(doc.uri);
      restore(doc.uri);
    }),
    workspace.onDidDeleteFiles((e) => {
      for (const uri of e.files) {
        cancel(uri);
        saved.delete(key(uri));
        collection.delete(uri);
      }
    }),
    workspace.onDidRenameFiles((e) => {
      for (const { oldUri } of e.files) {
        cancel(oldUri);
        saved.delete(key(oldUri));
        collection.delete(oldUri);
      }
    }),
    workspace.onDidChangeWorkspaceFolders(clear),
    workspace.onDidChangeConfiguration((e) => {
      if (!e.affectsConfiguration("qscan")) return;
      clear();
      for (const doc of workspace.textDocuments) queue(doc, 0);
    }),
  );
  for (const doc of workspace.textDocuments) queue(doc, 0);
}
