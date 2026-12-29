import { constants } from "node:fs";
import { open, lstat } from "node:fs/promises";

/** Limit local JSON before parsing. Read at most one byte beyond the size check. */
export async function readBoundedFile(path: string, maxBytes = 1_048_576): Promise<Buffer> {
  const handle = await open(path, constants.O_RDONLY | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > maxBytes)
      throw new Error(`expected a regular file of at most ${maxBytes} bytes`);
    const bytes = Buffer.alloc(stat.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset !== stat.size) throw new Error("file size changed while reading JSON");
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

/** Fail before creating sidecars or making optional requests. Callers must
 * still create the output exclusively to cover links and races. */
export async function assertNewOutput(path: string): Promise<void> {
  const exists = await lstat(path).catch((e: NodeJS.ErrnoException) => {
    if (e.code !== "ENOENT") throw e;
  });
  if (exists) throw new Error("refusing to overwrite an existing output path");
}
