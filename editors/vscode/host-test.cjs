/* eslint-disable @typescript-eslint/no-require-imports */
/* global require, exports */
const vscode = require("vscode");
const assert = require("node:assert/strict");
const { setTimeout: wait } = require("node:timers/promises");
const { writeFile } = require("node:fs/promises");
const { join } = require("node:path");

exports.run = async function () {
  const folder = vscode.workspace.workspaceFolders[0];
  const uri = vscode.Uri.joinPath(folder.uri, "qscan-fixture.ts");
  const doc = await vscode.workspace.openTextDocument(uri);
  const editor = await vscode.window.showTextDocument(doc);
  const extension = vscode.extensions.getExtension("quantakrypto.qscan");
  assert.ok(extension);
  await extension.activate();
  const invoke = (name) => vscode.commands.executeCommand("qscan." + name);
  const problems = () => vscode.languages.getDiagnostics(uri).filter((d) => d.source === "qScan");
  async function check(expected) {
    for (let i = 0; i < 60; i++) {
      if (Boolean(problems().length) === expected) return;
      await wait(100);
    }
    assert.equal(Boolean(problems().length), expected);
  }
  await invoke("scanFile");
  await check(true);
  assert.ok(problems()[0].code);
  assert.ok(!problems()[0].message.includes("TEST_MARKER"));
  await invoke("clear");
  await check(false);
  await invoke("scanWorkspace");
  await check(true);
  await editor.edit((edit) =>
    edit.replace(new vscode.Range(0, 0, doc.lineCount, 0), "const x = 1;\n"),
  );
  await check(false);
  await invoke("scanWorkspace");
  await check(false);
  await vscode.commands.executeCommand("workbench.action.files.revert");
  await check(true);
  await vscode.commands.executeCommand("workbench.action.closeActiveEditor");
  await wait(300);
  await check(true);
  await invoke("clear");
  await check(false);
  await writeFile(
    join(folder.uri.fsPath, "passed.txt"),
    "VS Code host passed file, workspace, dirty buffer, revert and clear checks.\n",
  );
};
