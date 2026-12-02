import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { readStore } from "@/lib/store"
import { pictureFromDetections } from "@/lib/picture"

export async function GET() {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  const store = await readStore()
  return NextResponse.json({
    detections: store.detections,
    visualization: pictureFromDetections(store.detections),
    emailOutbox: store.emailOutbox,
    telemetryCount: store.telemetryEvents.length,
    activeRuleCount: store.rules.filter((r) => r.status === "active").length,
    intelCount: store.intelIndicators.length,
  })
}
