import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { DetectionStatus } from "@/lib/types"

type Params = { params: Promise<{ id: string }> }

const ACTIONS: Record<string, DetectionStatus> = {
  resolve: "Resolved",
  flag_fp: "False Positive",
  investigate: "Investigating",
  reopen: "Active",
}
const STATUSES = new Set<unknown>(Object.values(ACTIONS))

/** How much an outcome moves the confidence of the rule that raised the detection. */
const TUNING: Partial<Record<DetectionStatus, number>> = { Resolved: 1, "False Positive": -5 }

export async function PATCH(request: Request, { params }: Params) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const { id } = await params
  const body = await readJsonObject<{ status: DetectionStatus; analystNotes: string; action: string }>(request)
  const nextStatus = body?.action !== undefined ? ACTIONS[body.action] : body?.status
  const changesStatus = body?.action !== undefined || body?.status !== undefined
  const notes = body?.analystNotes
  if (changesStatus && !STATUSES.has(nextStatus)) return jsonError("Unknown action or status.", 400)
  if (notes !== undefined && typeof notes !== "string") return jsonError("Notes must be text.", 400)
  if (!changesStatus && notes === undefined) return jsonError("Nothing to update.", 400)

  const updated = await updateStore((store) => {
    const det = store.detections.find((d) => d.id === id)
    if (!det) return null
    const now = new Date().toISOString()

    if (nextStatus && nextStatus !== det.status) {
      const rule = store.rules.find((r) => r.id === det.ruleId)
      // Undo the previous outcome first, so changing a verdict does not count twice.
      const delta = (TUNING[nextStatus] ?? 0) - (TUNING[det.status] ?? 0)
      if (rule && delta !== 0 && det.dataOrigin !== "demo") {
        rule.confidenceModifier = Math.max(-25, Math.min(15, rule.confidenceModifier + delta))
        rule.updatedAt = now
      }
      det.status = nextStatus
      det.resolvedBy = auth.user.email
      appendSyncLog(store, {
        category: "detection",
        message: `Detection ${det.id} marked as "${nextStatus}" by ${auth.user.email}.`,
        status: nextStatus === "False Positive" ? "warning" : "success",
        actor: auth.user.email,
      })
    }
    if (notes !== undefined) det.analystNotes = notes.trim().slice(0, 5000) || undefined
    det.updatedAt = now
    return det
  })

  if (!updated) return jsonError("Detection not found.", 404)
  return NextResponse.json({ detection: updated })
}
