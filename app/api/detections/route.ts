import { NextResponse } from "next/server"
import { requireApiUser } from "@/lib/auth-server"
import { blocklistCounts, loadBlocklists } from "@/lib/blocklists"
import { explainerStatus } from "@/lib/explainer"
import { pictureFromDetections } from "@/lib/picture"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"

export async function GET() {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const [store, ai, { file: blocklists }] = await Promise.all([readStore(), explainerStatus(), loadBlocklists()])
  // Demo records left by older releases are listed, but never counted as activity.
  const live = store.detections.filter((d) => d.dataOrigin !== "demo")
  return NextResponse.json({
    detections: store.detections,
    visualization: pictureFromDetections(live),
    emailOutbox: store.emailOutbox.slice(0, 50),
    emailCounts: {
      sent: store.emailOutbox.filter((m) => m.status === "sent").length,
      queued: store.emailOutbox.filter((m) => m.status === "queued").length,
      failed: store.emailOutbox.filter((m) => m.status === "failed").length,
    },
    telemetryCount: store.telemetryTotal,
    activeRuleCount: store.rules.filter((r) => r.status === "active").length,
    intelCount: store.intelIndicators.length,
    blocklistCount: Object.values(blocklistCounts(blocklists)).reduce((sum, count) => sum + count, 0),
    ai,
  })
}

/** Removes the demo records that older releases seeded. Real detections are never deleted. */
export async function DELETE() {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse

  const removed = await updateStore((store) => {
    const demoIds = new Set(store.detections.filter((d) => d.dataOrigin === "demo").map((d) => d.id))
    if (demoIds.size === 0) return 0
    store.detections = store.detections.filter((d) => !demoIds.has(d.id))
    store.emailOutbox = store.emailOutbox.filter((m) => !demoIds.has(m.detectionId))
    appendSyncLog(store, {
      category: "detection",
      message: `Removed ${demoIds.size} demo detection(s).`,
      status: "info",
      actor: auth.user.email,
    })
    return demoIds.size
  })
  return NextResponse.json({ removed })
}
