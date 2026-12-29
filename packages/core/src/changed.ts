/**
 * Incremental-scan helper: list the files that changed in a git working tree,
 * for feeding into {@link ScanOptions.files}. Tolerant of non-git directories —
 * returns an empty list rather than throwing.
 */
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

/** Run a git command in `cwd`, returning stdout or `null` on any failure. */
async function git(cwd: string, args: string[]): Promise<string | null> {
  try {
    const { stdout } = await execFileAsync("git", args, {
      cwd,
      maxBuffer: 64 * 1024 * 1024,
      windowsHide: true,
    });
    return stdout;
  } catch {
    return null;
  }
}

/** Git's -z disables quoting and preserves whitespace and newlines inside paths. */
function paths(stdout: string | null): string[] {
  return stdout ? stdout.split("\0").filter(Boolean) : [];
}

/**
 * Return the list of changed files (relative POSIX paths) under `root`.
 *
 * - With `since` (a ref / range), returns `git diff --name-only --diff-filter=ACMR <since>`
 *   plus currently-modified-but-uncommitted files, deduped.
 * - Without `since`, returns uncommitted changes (`git diff` working+staged) plus
 *   untracked files (`git ls-files --others --exclude-standard`).
 * - When `root` is not a git repository (or git is unavailable), returns `[]`.
 *
 * Deleted files are excluded (ACMR filter / existence is the caller's concern).
 */
export async function changedFiles(root: string, since?: string): Promise<string[]> {
  // Confirm this is a git work tree first; bail out tolerantly if not.
  const inside = await git(root, ["rev-parse", "--is-inside-work-tree"]);
  if (inside === null || inside.trim() !== "true") return [];

  const out = new Set<string>();
  const diffArgs = ["diff", "--name-only", "-z", "--relative", "--diff-filter=ACMR"];

  // `--relative` makes git emit paths relative to `root` (the scan cwd) rather
  // than repo-root-relative, so `scan()` can join them against a sub-directory
  // root. Without it, a `--changed` scan of a subdirectory resolves nothing.
  if (since) {
    // A `git diff` against `since` returns null ONLY when the command failed —
    // almost always an unknown ref/range (a typo like `--since maiin`). Surface
    // it instead of silently scanning just the uncommitted files and passing CI.
    const diff = await git(root, [...diffArgs, since]);
    if (diff === null) {
      throw new Error(`--since: git could not diff against "${since}" (unknown ref or range).`);
    }
    for (const f of paths(diff)) out.add(f);
  }

  // Always include local uncommitted edits (staged + unstaged), filtered to ACMR.
  for (const f of paths(await git(root, diffArgs))) out.add(f);
  for (const f of paths(await git(root, [...diffArgs, "--cached"]))) out.add(f);

  // Untracked (but not ignored) files.
  for (const f of paths(
    await git(root, ["ls-files", "-z", "--others", "--exclude-standard", "--", "."]),
  )) {
    out.add(f);
  }

  return [...out].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}
