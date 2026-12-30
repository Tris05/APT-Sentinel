import { randomBytes } from "node:crypto"
import { mkdir, readFile, rename, unlink, writeFile } from "node:fs/promises"
import path from "node:path"
import { aptRules, isPhaseId, phaseFromRuleTitle, phases, phaseSlugToTitle, type AptId } from "./data"
import { hashPassword, verifyPassword } from "./password"
import { extractMitreTechniquesFromText } from "./sigma-converter"
import type { AutoSyncSettings, SentinelStoreData, StoredRule, SyncLogEntry, UserRecord } from "./types"

const STORE_DIR = process.env.SENTINEL_DATA_DIR || path.join(process.cwd(), "data")
const STORE_PATH = path.join(STORE_DIR, "sentinel-store.json")
const STORE_VERSION = 2

const MAX_SYNC_LOGS = 200

export const DEFAULT_AUTO_SYNC: AutoSyncSettings = {
  enabled: false,
  intervalMinutes: 360,
  repo: process.env.GITHUB_SIGMA_REPO || "SigmaHQ/sigma",
  directory: process.env.GITHUB_SIGMA_DIR || "rules/windows/process_creation",
  limit: 20,
  includeIntel: true,
}

/** Next.js can load this module more than once per process, so the lock lives on globalThis. */
const shared = globalThis as typeof globalThis & { __sentinelWriteLock?: Promise<void> }

function buildBuiltinRules(now: string): StoredRule[] {
  const base = {
    format: "elk",
    source: "builtin",
    status: "active",
    confidenceModifier: 0,
    author: "APT Sentinel Core",
    createdAt: now,
    updatedAt: now,
  } as const

  const lifecycleRules = phases.flatMap((phase) =>
    phase.rules.map((r, idx): StoredRule => ({
      ...base,
      id: `builtin-phase-${phase.id}-${idx + 1}`,
      title: r.title,
      description: phase.description,
      phaseId: phase.id,
      elkQuery: r.query.replace(/^kql\s+/i, "").trim(),
      level: "medium",
      mitreTechniques: r.techniques,
    })),
  )

  const aptSpecificRules = (Object.keys(aptRules) as AptId[]).flatMap((aptId) =>
    aptRules[aptId].rules.map((r, idx): StoredRule => ({
      ...base,
      id: `builtin-apt-${aptId}-${idx + 1}`,
      title: r.title,
      description: `${aptRules[aptId].name} detection rule`,
      aptId,
      phaseId: phaseFromRuleTitle(r.title),
      elkQuery: r.query.replace(/^kql\s+/i, "").trim(),
      level: r.level || "high",
      mitreTechniques: extractMitreTechniquesFromText(r.title),
    })),
  )

  return [...lifecycleRules, ...aptSpecificRules]
}

const SEED_USERS = [
  {
    id: "usr-analyst-1",
    email: "analyst@apt-sentinel.local",
    name: "SOC Analyst",
    role: "analyst",
    env: "SEED_ANALYST_PASSWORD",
    devPassword: "Sentinel@2026!",
  },
  {
    id: "usr-admin-1",
    email: "admin@apt-sentinel.local",
    name: "Lead Threat Hunter",
    role: "admin",
    env: "SEED_ADMIN_PASSWORD",
    devPassword: "Admin@2026!",
  },
] as const

function seedUsers(now: string): UserRecord[] {
  return SEED_USERS.map(({ env, devPassword, ...user }) => {
    let password = process.env[env]
    let usesDefaultPassword = false
    if (!password && process.env.NODE_ENV === "production") {
      // The development passwords are public, so never seed them in production.
      password = randomBytes(12).toString("base64url")
      console.warn(`[apt-sentinel] Created ${user.email} with password ${password} - sign in and change it.`)
    } else if (!password) {
      password = devPassword
      usesDefaultPassword = true
    }
    return { ...user, passwordHash: hashPassword(password), usesDefaultPassword, createdAt: now }
  })
}

function buildInitialStore(): SentinelStoreData {
  const now = new Date().toISOString()
  const rules = buildBuiltinRules(now)
  return {
    version: STORE_VERSION,
    users: seedUsers(now),
    rules,
    detections: [],
    telemetryEvents: [],
    telemetryTotal: 0,
    intelIndicators: [],
    syncLogs: [
      {
        id: "log-init-1",
        category: "detection",
        message: `Initialized APT Sentinel store with ${rules.length} built-in detection rules. No detections have been ingested yet.`,
        status: "info",
        timestamp: now,
      },
    ],
    feedback: [],
    emailOutbox: [],
    autoSync: { ...DEFAULT_AUTO_SYNC },
    sigmaSkips: {},
  }
}

/** Brings a store written by an older release up to date without discarding anything. */
function migrate(store: SentinelStoreData): SentinelStoreData {
  if (store.version >= STORE_VERSION) return store
  const now = new Date().toISOString()

  // Refresh the bundled queries but keep each analyst's tuning and status.
  const existing = new Map(store.rules.map((r) => [r.id, r]))
  const builtins = buildBuiltinRules(now).map((fresh) => {
    const old = existing.get(fresh.id)
    return old
      ? { ...fresh, status: old.status, confidenceModifier: old.confidenceModifier, createdAt: old.createdAt }
      : fresh
  })
  store.rules = [...store.rules.filter((r) => r.source !== "builtin"), ...builtins]

  const outbox = new Map(store.emailOutbox.map((mail) => [mail.id, mail]))
  for (const det of store.detections) {
    if (/^D-1000[1-3]$/.test(det.id) && det.matchedClauses.length === 0) det.dataOrigin = "demo"
    det.summary = det.summary.replace(/ \[Flagged FP\]$/, "")
    if (isPhaseId(det.phase)) det.phase = phaseSlugToTitle[det.phase]
    det.emailStatus = det.emailOutboxId ? outbox.get(det.emailOutboxId)?.status : undefined
    det.emailSent = det.emailStatus === "sent"
  }

  for (const user of store.users) {
    const seed = SEED_USERS.find((s) => s.id === user.id)
    if (seed) user.usesDefaultPassword = verifyPassword(seed.devPassword, user.passwordHash)
  }

  store.telemetryTotal ??= store.telemetryEvents.length
  store.autoSync ??= { ...DEFAULT_AUTO_SYNC }
  store.sigmaSkips ??= {}
  store.version = STORE_VERSION
  return store
}

async function loadStore(): Promise<SentinelStoreData> {
  let raw: string
  try {
    raw = await readFile(STORE_PATH, "utf-8")
  } catch (err) {
    // Only a missing file means "first run". Anything else must not overwrite the data.
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err
    const initial = buildInitialStore()
    await writeStoreAtomic(initial)
    return initial
  }
  let parsed: SentinelStoreData
  try {
    parsed = JSON.parse(raw) as SentinelStoreData
  } catch {
    throw new Error(`${STORE_PATH} is not valid JSON. Restore it from a backup, or move it away to start fresh.`)
  }
  return migrate(parsed)
}

async function writeStoreAtomic(data: SentinelStoreData): Promise<void> {
  await mkdir(STORE_DIR, { recursive: true })
  const tmpPath = `${STORE_PATH}.${process.pid}.${randomBytes(4).toString("hex")}.tmp`
  await writeFile(tmpPath, JSON.stringify(data, null, 2), "utf-8")
  for (let attempt = 1; ; attempt++) {
    try {
      await rename(tmpPath, STORE_PATH)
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

function withLock<T>(task: () => Promise<T>): Promise<T> {
  const run = (shared.__sentinelWriteLock ?? Promise.resolve()).then(task)
  shared.__sentinelWriteLock = run.then(
    () => {},
    () => {},
  )
  return run
}

export async function readStore(): Promise<SentinelStoreData> {
  return withLock(loadStore)
}

export async function updateStore<T>(mutator: (draft: SentinelStoreData) => T | Promise<T>): Promise<T> {
  return withLock(async () => {
    const current = await loadStore()
    const result = await mutator(current)
    await writeStoreAtomic(current)
    return result
  })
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
  store.syncLogs.length = Math.min(store.syncLogs.length, MAX_SYNC_LOGS)
  return log
}
