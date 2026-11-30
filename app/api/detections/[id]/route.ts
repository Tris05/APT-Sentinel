import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { DetectionStatus } from "@/lib/types"

type Params = { params: Promise<{ id: string }> }

export async function PATCH(request: Request, { params }: Params) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  const { id } = await params
  try {
    const body = (await request.json()) as {
      status?: DetectionStatus
      analystNotes?: string
      action?: "resolve" | "flag_fp" | "investigate"
    }

    const updated = await updateStore((store) => {
      const det = store.detections.find((d) => d.id === id)
      if (!det) return null

      const now = new Date().toISOString()
      let nextStatus: DetectionStatus = det.status

      if (body.action === "resolve" || body.status === "Resolved") {
        nextStatus = "Resolved"
        const rule = store.rules.find((r) => r.id === det.ruleId)
        if (rule) {
          rule.confidenceModifier = Math.min(15, rule.confidenceModifier + 1)
          rule.updatedAt = now
        }
      } else if (body.action === "flag_fp" || body.status === "False Positive") {
        nextStatus = "False Positive"
        if (!det.summary.includes("[Flagged FP]")) {
          det.summary = `${det.summary} [Flagged FP]`
        }
        const rule = store.rules.find((r) => r.id === det.ruleId)
        if (rule) {
          rule.confidenceModifier = Math.max(-25, rule.confidenceModifier - 5)
          rule.updatedAt = now
        }
      } else if (body.action === "investigate" || body.status === "Investigating") {
        nextStatus = "Investigating"
      }

      det.status = nextStatus
      det.resolvedBy = auth.session.email
      det.updatedAt = now
      if (typeof body.analystNotes === "string") {
        det.analystNotes = body.analystNotes.trim()
      }

      appendSyncLog(store, {
        category: "detection",
        message: `Detection ${det.id} marked as "${nextStatus}" by ${auth.session.email}.`,
        status: nextStatus === "False Positive" ? "warning" : "success",
        actor: auth.session.email,
      })

      return det
    })

    if (!updated) {
      return NextResponse.json({ error: "Detection not found." }, { status: 404 })
    }

    return NextResponse.json({ detection: updated })
  } catch {
    return NextResponse.json({ error: "Invalid update payload." }, { status: 400 })
  }
}
