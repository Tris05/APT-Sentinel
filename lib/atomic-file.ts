import { randomBytes } from "node:crypto"
import { mkdir, rename, unlink, writeFile } from "node:fs/promises"
import path from "node:path"

/** Replaces a file in one step, so a crash never leaves it half written. */
export async function writeFileAtomic(filePath: string, text: string): Promise<void> {
  await mkdir(path.dirname(filePath), { recursive: true })
  const tmpPath = `${filePath}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`
  await writeFile(tmpPath, text, "utf-8")
  for (let attempt = 1; ; attempt++) {
    try {
      await rename(tmpPath, filePath)
      return
    } catch (err) {
      // On Windows, sync clients and antivirus briefly lock files they are reading.
      const locked = ["EPERM", "EBUSY", "EACCES"].includes((err as NodeJS.ErrnoException).code || "")
      if (!locked || attempt >= 8) {
        await unlink(tmpPath).catch(() => {})
        throw err
      }
      await new Promise((resolve) => setTimeout(resolve, 25 * attempt))
    }
  }
}
