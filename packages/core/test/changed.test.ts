/**
 * Tests for the changed-files incremental helper. Exercises the non-git
 * tolerance path always, and the git path when git is available on PATH.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import * as path from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

import { changedFiles, scan } from "../src/index.js";

const execFileAsync = promisify(execFile);

async function gitAvailable(): Promise<boolean> {
  try {
    await execFileAsync("git", ["--version"], { windowsHide: true });
    return true;
  } catch {
    return false;
  }
}

test("changedFiles returns [] outside a git repo (tolerant)", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-nogit-"));
  try {
    await writeFile(path.join(dir, "a.ts"), "x");
    assert.deepEqual(await changedFiles(dir), []);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("changedFiles lists untracked + modified files in a git repo", async (t) => {
  if (!(await gitAvailable())) {
    t.skip("git not available");
    return;
  }
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-git-"));
  try {
    const run = (args: string[]) => execFileAsync("git", args, { cwd: dir, windowsHide: true });
    await run(["init"]);
    await run(["config", "user.email", "t@example.com"]);
    await run(["config", "user.name", "t"]);
    await mkdir(path.join(dir, "src"), { recursive: true });
    await writeFile(path.join(dir, "src", "committed.ts"), "const a = 1;\n");
    await run(["add", "."]);
    await run(["commit", "-m", "init"]);

    // Now create an untracked file and modify a tracked one.
    await writeFile(path.join(dir, "src", "new.ts"), "const b = 2;\n");
    await writeFile(path.join(dir, "src", "committed.ts"), "const a = 2;\n");

    const changed = await changedFiles(dir);
    assert.ok(changed.includes("src/new.ts"), "untracked file listed");
    assert.ok(changed.includes("src/committed.ts"), "modified file listed");
    // Sorted output.
    assert.deepEqual([...changed].sort(), changed);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("changedFiles throws on an unknown --since ref (fails loudly, not silently)", async (t) => {
  if (!(await gitAvailable())) {
    t.skip("git not available");
    return;
  }
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-badsince-"));
  try {
    const run = (args: string[]) => execFileAsync("git", args, { cwd: dir, windowsHide: true });
    await run(["init"]);
    await run(["config", "user.email", "t@example.com"]);
    await run(["config", "user.name", "t"]);
    await writeFile(path.join(dir, "a.ts"), "const a = 1;\n");
    await run(["add", "."]);
    await run(["commit", "-m", "init"]);

    // A valid ref works…
    await assert.doesNotReject(changedFiles(dir, "HEAD"));
    // …a typo'd ref must reject rather than silently scanning only local edits.
    await assert.rejects(changedFiles(dir, "no-such-ref-xyz"), /since/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("changedFiles on a subdirectory returns paths relative to that subdir", async (t) => {
  if (!(await gitAvailable())) {
    t.skip("git not available");
    return;
  }
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-gitsub-"));
  try {
    const run = (args: string[], cwd = dir) =>
      execFileAsync("git", args, { cwd, windowsHide: true });
    await run(["init"]);
    await run(["config", "user.email", "t@example.com"]);
    await run(["config", "user.name", "t"]);
    await mkdir(path.join(dir, "pkg", "src"), { recursive: true });
    await mkdir(path.join(dir, "other"), { recursive: true });
    await writeFile(path.join(dir, "pkg", "src", "committed.ts"), "const a = 1;\n");
    await writeFile(path.join(dir, "other", "x.ts"), "const x = 1;\n");
    await run(["add", "."]);
    await run(["commit", "-m", "init"]);

    // Change a file inside the subdir, add an untracked one there, and touch a
    // sibling-dir file that must NOT show up when scanning the subdir.
    await writeFile(path.join(dir, "pkg", "src", "committed.ts"), "const a = 2;\n");
    await writeFile(path.join(dir, "pkg", "src", "new.ts"), "const b = 2;\n");
    await writeFile(path.join(dir, "other", "x.ts"), "const x = 2;\n");

    const subRoot = path.join(dir, "pkg");
    const changed = await changedFiles(subRoot);

    // Paths are relative to the subdir root (so scan() can join them), NOT
    // repo-root-relative ("pkg/src/...") — that was the silent-empty bug.
    assert.ok(changed.includes("src/committed.ts"), "modified file relative to subdir");
    assert.ok(changed.includes("src/new.ts"), "untracked file relative to subdir");
    assert.ok(
      !changed.some((f) => f.startsWith("pkg/") || f.includes("other/")),
      "no repo-root-relative or sibling-dir paths leak in",
    );
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("changedFiles preserves quoted, whitespace and non-ASCII paths in each Git view", async (t) => {
  if (!(await gitAvailable())) return t.skip("git not available");
  const dir = await mkdtemp(path.join(tmpdir(), "quantakrypto-gitpaths-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const run = (...args: string[]) => execFileAsync("git", args, { cwd: dir, windowsHide: true });
  await run("init");
  await run("config", "user.email", "t@example.com");
  await run("config", "user.name", "t");
  await run("config", "core.quotePath", "true");
  const tracked = "用户.ts";
  const committed = "変更.ts";
  const staged = " 段階.ts";
  const newFile = process.platform === "win32" ? " 新規.ts" : " 新規\nline.ts";
  const write = (name: string) => writeFile(path.join(dir, name), "crypto.createECDH('p256');\n");
  await writeFile(path.join(dir, tracked), "// original\n");
  await run("add", tracked);
  await run("commit", "-m", "init");
  await write(committed);
  await run("add", committed);
  await run("commit", "-m", "add file");
  await write(staged);
  await run("add", staged);
  await write(tracked);
  await write(newFile);
  const local = [tracked, staged, newFile];
  assert.deepEqual(await changedFiles(dir), local.sort());
  const files = await changedFiles(dir, "HEAD~1..HEAD");
  assert.deepEqual(files, [...local, committed].sort());
  const result = await scan({ root: dir, files });
  assert.equal(result.diagnostics?.unreadable, 0);
  assert.deepEqual(
    result.findings.map((f) => f.location.file),
    files,
  );
});
