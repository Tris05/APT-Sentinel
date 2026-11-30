import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { pullLiveThreatIntel } from "@/lib/feeds"
import { appendSyncLog, updateStore } from "@/lib/store"

export async function POST() {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const pull = await pullLiveThreatIntel()

    const summary = await updateStore((store) => {
      let addedCount = 0
      for (const item of pull.indicators) {
        const idx = store.intelIndicators.findIndex((existing) => existing.id === item.id)
        if (idx >= 0) {
          store.intelIndicators[idx] = item
        } else {
          store.intelIndicators.unshift(item)
          addedCount++
        }
      }
      if (store.intelIndicators.length > 150) {
        store.intelIndicators = store.intelIndicators.slice(0, 150)
      }
      store.lastIntelPullAt = new Date().toISOString()

      appendSyncLog(store, {
        category: "intel-pull",
        message: `Threat Intel Pull [${pull.sourcesSucceeded.join(", ") || "none"}]: retrieved ${pull.indicators.length} indicator(s), ${addedCount} new${
          pull.errors.length > 0 ? `; errors: ${pull.errors.join(" | ")}` : ""
        }.`,
        status: pull.sourcesSucceeded.length > 0 ? "success" : "error",
        actor: auth.session.email,
      })

      return {
        sourcesSucceeded: pull.sourcesSucceeded,
        errors: pull.errors,
        totalRetrieved: pull.indicators.length,
        addedCount,
        indicators: store.intelIndicators.slice(0, 25),
        pulledAt: store.lastIntelPullAt,
      }
    })

    if (pull.sourcesSucceeded.length === 0) {
      return NextResponse.json(
        { error: `All threat intel feeds failed: ${pull.errors.join("; ")}`, ...summary },
        { status: 502 },
      )
    }

    return NextResponse.json(summary)
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : String(err) },
      { status: 500 },
    )
  }
}
