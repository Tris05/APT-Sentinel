import { mkdir, readFile, rename, writeFile } from "node:fs/promises"
import path from "node:path"
import { aptRules, detectionData, phases, type AptId } from "./data"
import { hashPassword } from "./password"
import { extractMitreTechniquesFromText } from "./sigma-converter"
import type { DetectionRecord, SentinelStoreData, StoredRule, SyncLogEntry } from "./types"

const STORE_DIR = path.join(process.cwd(), "data")
const STORE_PATH = path.join(STORE_DIR, "sentinel-store.json")

let writeLock: Promise<void> = Promise.resolve()

function buildInitialStore(): SentinelStoreData {
  const now = new Date().toISOString()
  const rules: StoredRule[] = []

  for (const phase of phases) {
    phase.rules.forEach((r, idx) => {
      const cleanQuery = r.query.replace(/^kql\s+/i, "").trim()
      rules.push({
        id: `builtin-phase-${phase.id}-${idx + 1}`,
        title: `${phase.name} Rule #${idx + 1}`,
        description: phase.description,
        phaseId: phase.id,
        format: "elk",
        elkQuery: cleanQuery,
        source: "builtin",
        status: "active",
        level: "medium",
        mitreTechniques: extractMitreTechniquesFromText(cleanQuery),
        confidenceModifier: 0,
        author: "APT Sentinel Core",
        createdAt: now,
        updatedAt: now,
      })
    })
  }

  for (const [aptKey, apt] of Object.entries(aptRules) as Array<[AptId, (typeof aptRules)[AptId]]>) {
    apt.rules.forEach((r, idx) => {
      const cleanQuery = r.query.replace(/^kql\s+/i, "").trim()
      const title = r.title || `${apt.name} Rule #${idx + 1}`
      rules.push({
        id: `builtin-apt-${aptKey}-${idx + 1}`,
        title,
        description: `${apt.name} detection rule`,
        aptId: aptKey,
        format: "elk",
        elkQuery: cleanQuery,
        source: "builtin",
        status: "active",
        level: "high",
        mitreTechniques: extractMitreTechniquesFromText(`${title} ${cleanQuery}`),
        confidenceModifier: 0,
        author: "APT Sentinel Core",
        createdAt: now,
        updatedAt: now,
      })
    })
  }

  const detections: DetectionRecord[] = detectionData.map((d) => ({
    id: d.id,
    ruleId:
      d.attackName === "APT29"
        ? "builtin-apt-apt29-3"
        : d.attackName === "APT28"
          ? "builtin-apt-apt28-2"
          : "builtin-apt-volt-typhoon-2",
    attackName: d.attackName,
    aptId:
      d.attackName === "APT29"
        ? "apt29"
        : d.attackName === "APT28"
          ? "apt28"
          : "volt-typhoon",
    phase: d.phase,
    deviceId: d.deviceId,
    confidence: d.confidence,
    summary: d.summary,
    ragMode: "local-rag",
    ragCitations: [
      {
        sourceType: "apt_profile",
        label: `Baseline Profile: ${d.attackName}`,
        excerpt: d.summary,
        score: 0.9,
      },
    ],
    matchedClauses: [],
    status: d.status,
    emailSent: d.emailSent,
    emailOutboxId: d.emailSent ? "mail-seed-10001" : undefined,
    createdAt: now,
    updatedAt: now,
  }))

  return {
    version: 1,
    users: [
      {
        id: "usr-analyst-1",
        email: "analyst@apt-sentinel.local",
        name: "SOC Analyst",
        role: "analyst",
        passwordHash: hashPassword("Sentinel@2026!"),
        createdAt: now,
      },
      {
        id: "usr-admin-1",
        email: "admin@apt-sentinel.local",
        name: "Lead Threat Hunter",
        role: "admin",
        passwordHash: hashPassword("Admin@2026!"),
        createdAt: now,
      },
    ],
    rules,
    detections,
    telemetryEvents: [],
    intelIndicators: [],
    syncLogs: [
      {
        id: "log-init-1",
        category: "detection",
        message: `Initialized APT Sentinel store with ${rules.length} built-in detection rules and ${detections.length} baseline detections.`,
        status: "info",
        timestamp: now,
      },
    ],
    feedback: [],
    emailOutbox: [
      {
        id: "mail-seed-10001",
        detectionId: "D-10001",
        to: "soc-triage@apt-sentinel.local",
        subject: "[APT Sentinel][92% Confidence] APT29 (Execution) on WIN-DC001",
        body: "Baseline alert notification for D-10001: Credential theft via LSASS dump detected.",
        deliveryMode: "local-outbox",
        status: "queued",
        sentAt: now,
      },
    ],
  }
}

async function ensureStoreFile(): Promise<SentinelStoreData> {
  try {
    const raw = await readFile(STORE_PATH, "utf-8")
    return JSON.parse(raw) as SentinelStoreData
  } catch {
    await mkdir(STORE_DIR, { recursive: true })
    const initial = buildInitialStore()
    await writeStoreAtomic(initial)
    return initial
  }
}

async function writeStoreAtomic(data: SentinelStoreData): Promise<void> {
  await mkdir(STORE_DIR, { recursive: true })
  const tmpPath = `${STORE_PATH}.${process.pid}.${Date.now()}.tmp`
  await writeFile(tmpPath, JSON.stringify(data, null, 2), "utf-8")
  await rename(tmpPath, STORE_PATH)
}

export async function readStore(): Promise<SentinelStoreData> {
  await writeLock
  return ensureStoreFile()
}

export async function updateStore<T>(
  mutator: (draft: SentinelStoreData) => T | Promise<T>,
): Promise<T> {
  let result!: T
  const next = writeLock.then(async () => {
    const current = await ensureStoreFile()
    result = await mutator(current)
    await writeStoreAtomic(current)
  })
  writeLock = next.catch(() => {})
  await next
  return result
}

export function appendSyncLog(
  store: SentinelStoreData,
  entry: Omit<SyncLogEntry, "id" | "timestamp">,
): SyncLogEntry {
  const log: SyncLogEntry = {
    id: `log-${crypto.randomUUID().slice(0, 8)}`,
    timestamp: new Date().toISOString(),
    ...entry,
  }
  store.syncLogs.unshift(log)
  if (store.syncLogs.length > 200) {
    store.syncLogs = store.syncLogs.slice(0, 200)
  }
  return log
}
