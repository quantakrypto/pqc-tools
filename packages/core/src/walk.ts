/**
 * Filesystem walker. A zero-dependency recursive async generator that yields
 * scannable text files as relative POSIX paths. It honours a default ignore
 * list, user-supplied exclude patterns, a max file size, and a binary-extension
 * filter. The root may be a directory or a single file.
 */
import { lstat, readdir, stat } from "node:fs/promises";
import type { ScanSkips } from "./types.js";
import type { Dirent } from "node:fs";
import * as path from "node:path";

import { isManifestFile } from "./dependencies.js";

/** Directories ignored by default (can be disabled with noDefaultIgnores). */
const DEFAULT_IGNORES: readonly string[] = [
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  "out",
  "coverage",
  "vendor",
  ".turbo",
  ".cache",
];

/** Default maximum file size to read: 2 MiB. */
export const DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024;

/**
 * File extensions we treat as binary / non-text and therefore skip. Keeping this
 * as an extension allow-list-by-exclusion is cheap and avoids reading bytes.
 */
const BINARY_EXTENSIONS = new Set<string>([
  // images
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".bmp",
  ".ico",
  ".tiff",
  ".avif",
  // fonts
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".eot",
  // archives / compressed
  ".zip",
  ".gz",
  ".tgz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".tar",
  // media
  ".mp3",
  ".mp4",
  ".mov",
  ".avi",
  ".mkv",
  ".wav",
  ".flac",
  ".ogg",
  ".webm",
  // documents / binaries
  ".pdf",
  ".doc",
  ".docx",
  ".xls",
  ".xlsx",
  ".ppt",
  ".pptx",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".o",
  ".a",
  ".class",
  ".wasm",
  // data blobs / db
  ".db",
  ".sqlite",
  ".sqlite3",
  ".dat",
  ".pack",
  ".idx",
  // misc
  ".lock",
  ".map",
  ".min.js",
  ".node",
]);

/** Options accepted by {@link walkFiles}. */
interface WalkOptions {
  /**
   * Restrict to paths matching one of these include patterns (substring or
   * relative-path-prefix match). When omitted/empty, all files pass.
   */
  include?: string[];
  /** Extra exclude patterns (substring or relative-path-prefix match). */
  exclude?: string[];
  /** Disable the built-in directory ignore list. */
  noDefaultIgnores?: boolean;
  /** Max file size in bytes; larger files are skipped. */
  maxFileSize?: number;
  /** Include generated and bundled source files (including .min.js). */
  scanMinified?: boolean;
}

/** Normalise a path to forward-slash POSIX separators. */
export function toPosix(p: string): string {
  return p.split(path.sep).join("/");
}

/** A pattern is treated as a glob when it contains one of these metacharacters. */
function hasGlobMeta(pattern: string): boolean {
  return /[*?[]/.test(pattern);
}

/**
 * Translate a glob into an anchored RegExp: `*` matches within a path segment
 * (not `/`), `**` matches across segments, a leading `**` before a slash is an
 * optional path prefix, `?` matches a single non-`/` char, `[...]` is a
 * character class. Other regex
 * metacharacters are escaped.
 */
function globToRegExp(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        i++; // consume the second '*'
        if (glob[i + 1] === "/") {
          i++; // consume the trailing '/'
          re += "(?:.*/)?"; // zero or more path segments
        } else {
          re += ".*"; // '**' spanning segments
        }
      } else {
        re += "[^/]*"; // '*' within a segment
      }
    } else if (c === "?") {
      re += "[^/]";
    } else if (c === "[") {
      // Pass a character class through; find its closing ']'.
      const end = glob.indexOf("]", i + 1);
      if (end === -1) {
        re += "\\[";
      } else {
        re += glob.slice(i, end + 1);
        i = end;
      }
    } else if ("\\^$.|+(){}".includes(c)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp(`^${re}$`);
}

/** Memoized glob→RegExp so a pattern is compiled once, not once per file. */
const GLOB_CACHE = new Map<string, RegExp>();
function globRegExp(pattern: string): RegExp {
  let re = GLOB_CACHE.get(pattern);
  if (!re) {
    re = globToRegExp(pattern);
    GLOB_CACHE.set(pattern, re);
  }
  return re;
}

/**
 * True if `rel` (a POSIX relative path) matches any pattern. A pattern with a
 * glob metacharacter (`*`, `?`, `[`) is matched as an anchored glob; a plain
 * pattern keeps the historical substring / path-prefix semantics (so `"src"`
 * still matches `src/a.ts` and `"secrets"` matches anywhere).
 */
export function matchesAny(rel: string, patterns: readonly string[]): boolean {
  for (const pattern of patterns) {
    if (!pattern) continue;
    const p = toPosix(pattern).replace(/\/+$/, "");
    if (hasGlobMeta(p)) {
      if (globRegExp(p).test(rel)) return true;
      continue;
    }
    // Plain pattern: substring match (handles "src/legacy" or "secrets")...
    if (rel.includes(p)) return true;
    // ...and explicit path-prefix match ("foo" should match "foo/bar.ts").
    if (rel === p || rel.startsWith(`${p}/`)) return true;
  }
  return false;
}

/** True if `rel` (a POSIX relative path) matches any exclude pattern. */
function isExcluded(rel: string, exclude: readonly string[]): boolean {
  return matchesAny(rel, exclude);
}

/**
 * True if `rel` passes the include filter. An empty include list means "include
 * everything"; otherwise the file must match at least one include pattern.
 */
function isIncluded(rel: string, include: readonly string[]): boolean {
  if (include.length === 0) return true;
  return matchesAny(rel, include);
}

/** True if the file's extension marks it as binary / non-text. */
export function isBinaryPath(rel: string): boolean {
  const lower = rel.toLowerCase();
  // Handle compound extensions like ".min.js" first.
  if (lower.endsWith(".min.js")) return true;
  const ext = path.posix.extname(lower);
  return BINARY_EXTENSIONS.has(ext);
}

/**
 * Binary cryptographic key containers we DO want to scan — Java/PKCS#12 keystores
 * and binary OpenPGP keyrings/messages. Unlike the images/archives above these are
 * read byte-preserving (latin1) and exempted from the minified skip, so the
 * keystore + openpgp detectors can identify them by magic number / packet tag.
 * Kept separate from {@link BINARY_EXTENSIONS} so those detectors can opt in.
 */
const KEYSTORE_EXTENSIONS = new Set<string>([
  ".jks",
  ".keystore",
  ".jceks",
  ".bks",
  ".p12",
  ".pfx",
  // Binary OpenPGP keyrings / messages (armored .asc is text; handled elsewhere).
  ".gpg",
  ".pgp",
  ".kbx",
]);

/**
 * True if the path is a binary cryptographic key container we scan byte-preserving.
 * Uses a suffix match (not `extname`) so it agrees with the detectors' `hasExtension`
 * even for a bare dotfile literally named e.g. `.gpg` (where `extname` returns "").
 */
export function isKeystorePath(rel: string): boolean {
  const lower = rel.toLowerCase();
  for (const ext of KEYSTORE_EXTENSIONS) if (lower.endsWith(ext)) return true;
  return false;
}

/**
 * Compound / pattern extensions that mark generated or bundled output we skip
 * by default (beyond `.min.js` / `.map`, which {@link isBinaryPath} handles).
 */
const GENERATED_PATH_RE =
  /(?:\.min\.[mc]?js|[.-]min\.[mc]?js|\.bundle\.[mc]?js|\.chunk\.[mc]?js|\.generated\.[jt]sx?|_pb\.js|\.pb\.go)$/i;

/** True if the path looks like generated / bundled output (by name). */
export function isGeneratedPath(rel: string): boolean {
  return GENERATED_PATH_RE.test(rel.toLowerCase());
}

/**
 * Heuristic content check for machine-minified / generated files with no
 * telltale extension: a very long average line length, or any single line over
 * ~50 KB, in the first ~64 KB sampled. Used at read time, not in the walker.
 */
export function looksMinified(content: string): boolean {
  const sample = content.length > 65_536 ? content.slice(0, 65_536) : content;
  if (sample.length === 0) return false;
  let maxLine = 0;
  let cur = 0;
  let lines = 1;
  for (let i = 0; i < sample.length; i++) {
    if (sample.charCodeAt(i) === 10 /* \n */) {
      if (cur > maxLine) maxLine = cur;
      cur = 0;
      lines++;
    } else {
      cur++;
    }
  }
  if (cur > maxLine) maxLine = cur;
  if (maxLine > 50_000) return true;
  const avgLine = sample.length / lines;
  return avgLine > 1_000;
}

/** A scannable file plus the byte size the walker already stat'd for it. */
export interface WalkedFile {
  /** Relative POSIX path from the walk root. */
  rel: string;
  /** File size in bytes (from the walker's own stat; never re-stat downstream). */
  size: number;
}

/**
 * Recursively yield scannable file paths (relative to `root`, POSIX) under a
 * directory. If `root` points at a single file, yields just that file's
 * basename (subject to the size / binary filters). Thin wrapper over
 * {@link walkFilesSized} that drops the size (the historical string-yielding API).
 */
export async function* walkFiles(root: string, options: WalkOptions = {}): AsyncGenerator<string> {
  for await (const f of walkFilesSized(root, options)) yield f.rel;
}

/**
 * Like {@link walkFiles} but yields each file WITH the byte size the walker
 * already obtained while applying the size limit. Callers that need sizes (the
 * parallel scanner's byte-balanced chunking) consume this directly so they do
 * not stat every file a second time (P2 double-stat elimination).
 */
export async function* walkFilesSized(
  root: string,
  options: WalkOptions & { files?: string[] } = {},
  onSkip?: (reason: keyof ScanSkips) => void,
): AsyncGenerator<WalkedFile> {
  const ctx: WalkContext = {
    include: options.include ?? [],
    exclude: options.exclude ?? [],
    maxFileSize: options.maxFileSize ?? DEFAULT_MAX_FILE_SIZE,
    ignores: options.noDefaultIgnores ? [] : DEFAULT_IGNORES,
    scanMinified: options.scanMinified === true,
    onSkip,
  };

  const rootStat = await stat(root);

  // Single-file mode: yield the file itself (by basename) if it passes filters.
  if (rootStat.isFile()) {
    const name = toPosix(path.basename(root));
    if (
      (!options.files || options.files.some((file) => toPosix(file) === name)) &&
      eligiblePath(name, ctx) &&
      withinLimit(name, rootStat.size, ctx)
    ) {
      yield { rel: name, size: rootStat.size };
    }
    return;
  }

  // Explicit scans skip traversal, but still apply all file filters before
  // the serial scanner or worker pool reads a file. Preserve read diagnostics
  // for paths that disappeared since Git listed them.
  if (options.files) {
    for (const rel of [...new Set(options.files.map(toPosix))].sort()) {
      if (path.isAbsolute(rel) || rel.split("/").includes("..")) {
        onSkip?.("excluded");
        continue;
      }
      if (!eligiblePath(rel, ctx)) continue;
      const file = await sizeFile(path.join(root, rel), rel, ctx);
      if (file) yield file;
    }
    return;
  }

  yield* walkDir(root, "", ctx);
}

interface WalkContext {
  include: readonly string[];
  exclude: readonly string[];
  maxFileSize: number;
  ignores: readonly string[];
  scanMinified: boolean;
  onSkip?: (reason: keyof ScanSkips) => void;
}

/** Manifest names like yarn.lock and generated .min.js override the binary heuristic. */
function eligiblePath(rel: string, ctx: WalkContext): boolean {
  if (isExcluded(rel, ctx.exclude) || !isIncluded(rel, ctx.include)) {
    ctx.onSkip?.("excluded");
    return false;
  }
  if (isManifestFile(rel)) return true;
  if (isGeneratedPath(rel)) {
    if (!ctx.scanMinified) ctx.onSkip?.("generated");
    return ctx.scanMinified;
  }
  if (!isBinaryPath(rel)) return true;
  ctx.onSkip?.("binary");
  return false;
}

function withinLimit(rel: string, size: number, ctx: WalkContext): boolean {
  if (passesSizeLimit(rel, size, ctx.maxFileSize)) return true;
  ctx.onSkip?.("oversized");
  return false;
}

async function sizeFile(
  abs: string,
  rel: string,
  ctx: WalkContext,
): Promise<WalkedFile | undefined> {
  try {
    const info = await lstat(abs);
    if (!info.isFile()) {
      ctx.onSkip?.(info.isSymbolicLink() ? "symlinks" : "excluded");
      return undefined;
    }
    if (withinLimit(rel, info.size, ctx)) return { rel, size: info.size };
  } catch {
    ctx.onSkip?.("unreadable");
  }
  return undefined;
}

/**
 * Manifests bypass the normal file-size cap (they carry the whole dependency
 * tree and must not be dropped), but still get a generous hard ceiling so a
 * pathological or hostile lockfile can't be read unbounded and OOM the scan.
 * 16 MiB comfortably covers real monorepo lockfiles (npm's own is well under 5).
 */
export const MANIFEST_MAX_BYTES = 16 * 1024 * 1024;

/**
 * True if a file passes the size limit. Dependency manifests (package.json /
 * package-lock.json / yarn.lock / …) get the larger {@link MANIFEST_MAX_BYTES}
 * ceiling instead of the ordinary cap, so large lockfiles still get scanned for
 * vulnerable dependencies without letting an enormous one exhaust memory.
 * Exported for unit testing.
 */
export function passesSizeLimit(rel: string, size: number, maxFileSize: number): boolean {
  // Uses the single {@link isManifestFile} definition.
  if (isManifestFile(rel)) return size <= MANIFEST_MAX_BYTES;
  return size <= maxFileSize;
}

/** Internal recursive directory walker. `relDir` is POSIX-relative to the root. */
async function* walkDir(
  absDir: string,
  relDir: string,
  ctx: WalkContext,
): AsyncGenerator<WalkedFile> {
  let entries: Dirent[];
  try {
    entries = await readdir(absDir, { withFileTypes: true });
  } catch {
    ctx.onSkip?.("unreadable");
    return;
  }

  // Stable, deterministic ordering for reproducible scans.
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

  for (const entry of entries) {
    const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
    const abs = path.join(absDir, entry.name);

    if (entry.isSymbolicLink()) {
      ctx.onSkip?.("symlinks");
      continue;
    }

    if (entry.isDirectory()) {
      if (ctx.ignores.includes(entry.name)) {
        ctx.onSkip?.("ignoredDirectories");
        continue;
      }
      if (isExcluded(rel, ctx.exclude)) {
        ctx.onSkip?.("excluded");
        continue;
      }
      yield* walkDir(abs, rel, ctx);
      continue;
    }

    if (!entry.isFile() || !eligiblePath(rel, ctx)) continue;
    const file = await sizeFile(abs, rel, ctx);
    if (file) yield file;
  }
}
