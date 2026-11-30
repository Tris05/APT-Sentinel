import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { dispatchAlertEmail } from "@/lib/email"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as { detectionId?: string; recipient?: string }
    if (!body.detectionId) {
      return NextResponse.json({ error: "detectionId is required." }, { status: 400 })
    }

    const snapshot = await readStore()
    const target = snapshot.detections.find((d) => d.id === body.detectionId)
    if (!target) {
      return NextResponse.json({ error: "Detection not found." }, { status: 404 })
    }

    const emailEntry = await dispatchAlertEmail(target, body.recipient?.trim() || undefined)

    const updated = await updateStore((store) => {
      const det = store.detections.find((d) => d.id === body.detectionId)
      if (det) {
        det.emailSent = emailEntry.status !== "failed"
        det.emailOutboxId = emailEntry.id
        det.updatedAt = new Date().toISOString()
      }
      store.emailOutbox.unshift(emailEntry)
      appendSyncLog(store, {
        category: "email",
        message: `Alert email (${emailEntry.deliveryMode}, ${emailEntry.status}) for ${target.id} -> ${emailEntry.to}`,
        status: emailEntry.status === "failed" ? "error" : "success",
        actor: auth.session.email,
      })
      return { detection: det, email: emailEntry }
    })

    return NextResponse.json(updated)
  } catch {
    return NextResponse.json({ error: "Failed to dispatch alert email." }, { status: 500 })
  }
}
