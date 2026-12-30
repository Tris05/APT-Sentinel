/** Import this first: it points the store at a throwaway folder and turns every integration off. */
import { mkdtempSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"

export const dataDir = mkdtempSync(path.join(tmpdir(), "apt-sentinel-test-"))
process.env.SENTINEL_DATA_DIR = dataDir
for (const key of ["SMTP_HOST", "OPENAI_API_KEY", "OTX_API_KEY", "ELASTICSEARCH_URL", "ALERT_EMAIL_THRESHOLD"]) {
  delete process.env[key]
}
// A model running on this computer must not change the results.
process.env.OLLAMA_URL = "off"
