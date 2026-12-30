import { runGithubSync, runIntelPull } from "./jobs"
import { readStore, updateStore } from "./store"
import type { AutoSyncSettings } from "./types"

const TICK_MS = 60_000
const ACTOR = "auto-sync"

const shared = globalThis as typeof globalThis & {
  __sentinelScheduler?: ReturnType<typeof setInterval>
  __sentinelSyncRunning?: boolean
}

export function isSyncDue(settings: AutoSyncSettings, now = Date.now()): boolean {
  if (!settings.enabled) return false
  if (!settings.lastRunAt) return true
  return now - Date.parse(settings.lastRunAt) >= settings.intervalMinutes * 60_000
}

export async function runScheduledSync(): Promise<boolean> {
  if (shared.__sentinelSyncRunning) return false
  shared.__sentinelSyncRunning = true
  try {
    const { autoSync } = await readStore()
    if (!isSyncDue(autoSync)) return false

    // Recorded first, so a failing feed is retried next interval and not every tick.
    await updateStore((store) => {
      store.autoSync.lastRunAt = new Date().toISOString()
    })
    // Both jobs write their own failures to the activity log.
    await runGithubSync({ actor: ACTOR }).catch(() => {})
    if (autoSync.includeIntel) await runIntelPull(ACTOR)
    return true
  } finally {
    shared.__sentinelSyncRunning = false
  }
}

export function startScheduler(): void {
  if (shared.__sentinelScheduler) return
  shared.__sentinelScheduler = setInterval(() => {
    runScheduledSync().catch((err) => console.error("[apt-sentinel] Scheduled sync failed:", err))
  }, TICK_MS)
  shared.__sentinelScheduler.unref()
}
