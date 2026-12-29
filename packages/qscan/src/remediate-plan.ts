/** Private, versioned plans for qremediate. No provider or git access. */
import { createHash } from "node:crypto";
import { isUtf8 } from "node:buffer";
import { constants } from "node:fs";
import { lstat, open, readFile, realpath, writeFile, type FileHandle } from "node:fs/promises";
import path from "node:path";

import {
  VERSION,
  codemodFor,
  fingerprintFinding,
  parseBoundedJson,
  remediateFindings,
  type Finding,
  type Patch,
  type PolicyContext,
  type VerifiedPatch,
} from "@quantakrypto/core";
import type { RemediateOptions } from "./remediate-cli.js";
import { readBoundedFile } from "./local-json.js";

const MAX_PLAN_BYTES = 16 * 1024 * 1024;

interface Entry extends Patch {
  line: number;
  column?: number;
  fingerprint: string;
  beforeHash: string;
}

interface Plan {
  version: 1;
  toolVersion: string;
  patches: Entry[];
}

const hash = (text: string | Buffer) => createHash("sha256").update(text).digest("hex");
const digest = (value: unknown) => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);

export function planOptionError(o: RemediateOptions): string | undefined {
  const paths = [o.savePlan, o.reviewPlan, o.applyPlan].filter((p) => p !== undefined);
  if (paths.length > 1 || paths.some((p) => !p?.trim()))
    return "Choose one plan operation with a non-empty file path";
  if (o.approvePlan !== undefined && !o.applyPlan) return "--approve-plan requires --apply-plan";
  if (!paths.length) return;
  if (o.applyPlan) {
    if (o.mode !== "apply" || !digest(o.approvePlan))
      return "--apply-plan requires --approve-plan with the reviewed SHA-256 digest and apply mode";
  } else if (o.mode !== "diff" || o.applyLlm) {
    return "Saving or reviewing a plan requires diff mode without --apply-llm";
  }
  if (
    !o.savePlan &&
    (o.llm || o.provider !== undefined || o.model !== undefined || o.maxLlm !== undefined)
  )
    return "Review and apply run offline. Remove the model and provider options";
}

/** Resolve the user-selected root once. A single-file scan still reports its basename. */
export async function planBase(root: string): Promise<string> {
  const info = await lstat(root);
  if (!info.isDirectory() && !info.isFile())
    throw new Error("Choose a regular file or directory for the plan");
  return realpath(info.isFile() ? path.dirname(root) : root);
}

function validateName(file: string) {
  if (
    typeof file !== "string" ||
    file.includes("\\") ||
    file.includes(":") ||
    /[\p{Cc}\p{Cf}]/u.test(file) ||
    file.split("/").some((part) => !part || part === "." || part === "..")
  )
    throw new Error("Invalid relative path in plan");
}

/** Refuse links anywhere below the selected root, including linked regular files. */
async function target(root: string, file: string) {
  validateName(file);
  const abs = path.join(root, file);
  const info = await lstat(abs);
  if (!info.isFile() || info.nlink !== 1 || (await realpath(abs)) !== abs)
    throw new Error(`Expected a regular, unlinked file inside the selected root for ${file}`);
  return { abs, info };
}

/** Validate the input before exposing it to an optional provider during planning. */
export async function readRemediationSource(abs: string): Promise<string> {
  const bytes = await readFile(abs);
  if (!isUtf8(bytes) || bytes.includes(0))
    throw new Error("Expected UTF-8 source text for remediation");
  return bytes.toString("utf8");
}

export async function readPlanSource(root: string, file: string): Promise<string> {
  return readRemediationSource((await target(root, file)).abs);
}

function validText(value: unknown): value is string {
  return (
    typeof value === "string" && !value.includes("\0") && Buffer.from(value).toString() === value
  );
}

function validate(plan: Plan) {
  if (
    plan?.version !== 1 ||
    plan.toolVersion !== VERSION ||
    !Array.isArray(plan.patches) ||
    !plan.patches.length ||
    Object.keys(plan).some((key) => !["version", "toolVersion", "patches"].includes(key))
  )
    throw new Error("Invalid plan or different qremediate version");
  const fields = new Set([
    "path",
    "source",
    "ruleId",
    "line",
    "column",
    "fingerprint",
    "beforeHash",
    "newContent",
  ]);
  const seen = new Set<string>();
  for (const p of plan.patches) {
    if (
      !p ||
      Object.keys(p).some((key) => !fields.has(key)) ||
      !digest(p.fingerprint) ||
      !digest(p.beforeHash) ||
      !validText(p.newContent) ||
      typeof p.ruleId !== "string" ||
      !p.ruleId ||
      !Number.isSafeInteger(p.line) ||
      p.line < 1 ||
      (p.column !== undefined && (!Number.isSafeInteger(p.column) || p.column < 1)) ||
      (p.source !== "llm" && p.source !== "codemod")
    )
      throw new Error("Invalid plan entry");
    validateName(p.path);
    if (seen.has(p.path)) throw new Error("Duplicate target in plan");
    seen.add(p.path);
  }
}

export function createPlan(
  root: string,
  patches: VerifiedPatch[],
  cache: Map<string, string>,
): Plan {
  const entries = patches.map(({ patch, finding }) => {
    const before = cache.get(path.resolve(root, patch.path));
    if (before === undefined) throw new Error("Missing original for plan");
    const { path: file, source, ruleId, newContent } = patch;
    return {
      path: file,
      source,
      ruleId,
      line: finding.location.line,
      column: finding.location.column,
      fingerprint: fingerprintFinding(finding),
      beforeHash: hash(before),
      newContent,
    };
  });
  const plan: Plan = { version: 1, toolVersion: VERSION, patches: entries };
  validate(plan);
  return plan;
}

export async function savePlan(file: string, plan: Plan): Promise<string> {
  const bytes = JSON.stringify(plan, null, 2) + "\n";
  if (Buffer.byteLength(bytes) > MAX_PLAN_BYTES)
    throw new Error("Remediation plan exceeds 16 MiB. Select a smaller project or file");
  await writeFile(file, bytes, { flag: "wx", mode: 0o600 });
  return hash(bytes);
}

export async function loadPlan(file: string, approve?: string, applyLlm = false) {
  if (!(await lstat(file)).isFile()) throw new Error("Expected a regular plan file");
  const bytes = await readBoundedFile(file, MAX_PLAN_BYTES);
  const planDigest = hash(bytes);
  if (approve !== undefined && approve !== planDigest)
    throw new Error("Plan digest differs from the approved SHA-256. Review the plan again");
  let plan: Plan;
  try {
    plan = parseBoundedJson(bytes, MAX_PLAN_BYTES) as Plan;
  } catch {
    throw new Error("Invalid plan JSON");
  }
  validate(plan);
  if (approve !== undefined && applyLlm !== true && plan.patches.some((p) => p.source === "llm"))
    throw new Error("This plan contains LLM edits. Review them and explicitly pass --apply-llm");
  return { plan, planDigest };
}

interface Pending {
  entry: Entry;
  handle: FileHandle;
  before: string;
  finding: Finding;
}

/** Use positional writes. Reading the original moved the descriptor's cursor to EOF. */
async function replace(handle: FileHandle, content: string) {
  const data = Buffer.from(content);
  let offset = 0;
  while (offset < data.length) {
    const { bytesWritten } = await handle.write(data, offset, data.length - offset, offset);
    if (!bytesWritten) throw new Error("Short write applying plan");
    offset += bytesWritten;
  }
  await handle.truncate(data.length);
  await handle.sync();
}

/** No target is changed until every descriptor is open and every gate has passed. */
async function commit(pending: Pending[]) {
  const started: Pending[] = [];
  try {
    for (const p of pending) {
      started.push(p);
      await replace(p.handle, p.entry.newContent);
    }
  } catch (error) {
    const rollback = await Promise.allSettled(started.map((p) => replace(p.handle, p.before)));
    if (rollback.some((result) => result.status === "rejected"))
      throw new Error(
        "Plan write failed and rollback was incomplete. Inspect all targets before retrying",
        { cause: error },
      );
    throw error;
  }
}

/** Match against the live scan and replay the same policy and verifier on the exact approved bytes. */
export async function verifyPlan(
  root: string,
  plan: Plan,
  findings: Finding[],
  policy: PolicyContext,
  apply: boolean,
): Promise<Map<string, string>> {
  const byFile = new Map<string, Finding[]>();
  for (const f of findings) {
    const group = byFile.get(f.location.file) ?? [];
    group.push(f);
    byFile.set(f.location.file, group);
  }
  const pending: Pending[] = [];
  const handles: FileHandle[] = [];
  const seen = new Set<string>();
  try {
    for (const entry of plan.patches) {
      const matches = byFile
        .get(entry.path)
        ?.filter(
          (f) =>
            f.ruleId === entry.ruleId &&
            f.location.line === entry.line &&
            f.location.column === entry.column &&
            fingerprintFinding(f) === entry.fingerprint,
        );
      if (matches?.length !== 1)
        throw new Error(`Stale or ambiguous plan finding in ${entry.path}`);
      const finding = matches[0];
      const { abs, info } = await target(root, entry.path);
      const handle = await open(
        abs,
        (apply ? constants.O_RDWR : constants.O_RDONLY) | constants.O_NOFOLLOW,
      );
      handles.push(handle);
      const actual = await handle.stat();
      const id = `${actual.dev}:${actual.ino}`;
      if (
        !actual.isFile() ||
        actual.nlink !== 1 ||
        info.dev !== actual.dev ||
        info.ino !== actual.ino ||
        seen.has(id)
      )
        throw new Error("Plan paths changed or alias the same target");
      seen.add(id);
      const bytes = await handle.readFile();
      const before = bytes.toString("utf8");
      if (!bytes.equals(Buffer.from(before)) || hash(bytes) !== entry.beforeHash)
        throw new Error(`Stale or invalid UTF-8 input for ${entry.path}`);
      // A source label alone must never grant the codemod exemption from LLM policy.
      if (
        entry.source === "codemod" &&
        codemodFor(finding)?.apply(before, finding)?.newContent !== entry.newContent
      )
        throw new Error(`Plan does not match the current codemod for ${entry.path}`);
      pending.push({ entry, handle, before, finding });
    }
    const rows = new Map(pending.map((p) => [p.finding, p]));
    const checked = await remediateFindings([...rows.keys()], {
      policy,
      readContent: (f) => rows.get(f)!.before,
      patchSource: (f) => rows.get(f)!.entry,
    });
    if (checked.rejected.length || checked.applied.length !== plan.patches.length)
      throw new Error(`Plan rejected. ${checked.rejected[0]?.reason ?? "Missing verification"}`);
    if (apply) {
      // Recheck every file after scanning and verification, before the first write.
      for (const p of pending) {
        const { abs, info } = await target(root, p.entry.path);
        const opened = await p.handle.stat();
        if (
          info.dev !== opened.dev ||
          info.ino !== opened.ino ||
          hash(await readFile(abs)) !== p.entry.beforeHash
        )
          throw new Error(`Input changed while verifying ${p.entry.path}`);
      }
      await commit(pending);
    }
    return new Map(pending.map((p) => [p.entry.path, p.before]));
  } finally {
    await Promise.all(handles.map((h) => h.close()));
  }
}
