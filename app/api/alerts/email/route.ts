import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { dispatchAlertEmail, isEmailAddress } from "@/lib/email"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ detectionId: string; recipient: string }>(request)
  if (!body?.detectionId) return jsonError("detectionId is required.", 400)
  const recipient = String(body.recipient || "").trim()
  if (recipient && !isEmailAddress(recipient)) return jsonError("Recipient must be a single email address.", 400)

  const snapshot = await readStore()
  const target = snapshot.detections.find((d) => d.id === body.detectionId)
  if (!target) return jsonError("Detection not found.", 404)

  const email = await dispatchAlertEmail(target, recipient || undefined)
  const detection = await updateStore((store) => {
    const det = store.detections.find((d) => d.id === body.detectionId)
    if (det) {
      // A later failure does not undo an alert that was already delivered.
      if (!det.emailSent) det.emailStatus = email.status
      det.emailSent ||= email.status === "sent"
      det.emailOutboxId = email.id
      det.updatedAt = new Date().toISOString()
    }
    store.emailOutbox.unshift(email)
    appendSyncLog(store, {
      category: "email",
      message: `Alert email (${email.deliveryMode}, ${email.status}) for ${target.id} -> ${email.to}${email.error ? `: ${email.error}` : ""}`,
      status: email.status === "failed" ? "error" : email.status === "queued" ? "warning" : "success",
      actor: auth.user.email,
    })
    return det
  })
  return NextResponse.json({ detection, email })
}
