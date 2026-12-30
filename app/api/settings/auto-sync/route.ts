import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { validateGithubSource } from "@/lib/feeds"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { AutoSyncSettings } from "@/lib/types"

const MIN_INTERVAL_MINUTES = 15
const MAX_INTERVAL_MINUTES = 7 * 24 * 60

export async function PUT(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<AutoSyncSettings>(request)
  if (!body) return jsonError("Invalid settings.", 400)
  const interval = Number(body.intervalMinutes)
  const limit = Number(body.limit)
  if (!Number.isInteger(interval) || interval < MIN_INTERVAL_MINUTES || interval > MAX_INTERVAL_MINUTES) {
    return jsonError(`Interval must be between ${MIN_INTERVAL_MINUTES} and ${MAX_INTERVAL_MINUTES} minutes.`, 400)
  }
  if (!Number.isInteger(limit) || limit < 1 || limit > 100) {
    return jsonError("Rules per sync must be between 1 and 100.", 400)
  }
  let source: { repo: string; directory: string }
  try {
    source = validateGithubSource(String(body.repo || ""), String(body.directory || ""))
  } catch (err) {
    return jsonError(err instanceof Error ? err.message : "Invalid repository.", 400)
  }

  const autoSync = await updateStore((store) => {
    store.autoSync = {
      ...store.autoSync,
      ...source,
      enabled: body.enabled === true,
      includeIntel: body.includeIntel === true,
      intervalMinutes: interval,
      limit,
    }
    appendSyncLog(store, {
      category: "settings",
      message: store.autoSync.enabled
        ? `Automatic sync turned on: ${source.repo}/${source.directory} every ${interval} minutes.`
        : "Automatic sync turned off.",
      status: "info",
      actor: auth.user.email,
    })
    return store.autoSync
  })
  return NextResponse.json({ autoSync })
}
