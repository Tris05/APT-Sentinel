import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { FeedbackEntry } from "@/lib/types"

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<Pick<FeedbackEntry, "verdict" | "targetType" | "targetId" | "comment">>(request)
  const comment = String(body?.comment || "").trim().slice(0, 5000)
  const verdict = body?.verdict ?? "approve"
  const targetType = body?.targetType ?? "general"
  const targetId = String(body?.targetId || "").trim() || undefined
  if (!comment) return jsonError("Feedback comment is required.", 400)
  if (!["approve", "discard", "tune"].includes(verdict)) return jsonError("Unknown verdict.", 400)
  if (!["rule", "detection", "general"].includes(targetType)) return jsonError("Unknown feedback target.", 400)
  if (targetType !== "general" && !targetId) return jsonError(`Choose a ${targetType} for this feedback.`, 400)

  const saved = await updateStore((store) => {
    const detection = targetType === "detection" ? store.detections.find((d) => d.id === targetId) : undefined
    const ruleId = targetType === "rule" ? targetId : detection?.ruleId
    const rule = ruleId ? store.rules.find((r) => r.id === ruleId) : undefined
    if ((targetType === "rule" && !rule) || (targetType === "detection" && !detection)) return null

    const now = new Date().toISOString()
    const feedback: FeedbackEntry = {
      id: `fb-${crypto.randomUUID().slice(0, 8)}`,
      targetType,
      targetId,
      verdict,
      comment,
      analystEmail: auth.user.email,
      createdAt: now,
    }
    store.feedback.unshift(feedback)

    if (rule) {
      if (verdict === "approve") {
        rule.confidenceModifier = Math.min(15, rule.confidenceModifier + 3)
        rule.status = "active"
      } else if (verdict === "discard") {
        rule.status = "deprecated"
      } else {
        rule.confidenceModifier = Math.max(-25, rule.confidenceModifier - 3)
      }
      rule.updatedAt = now
    }
    appendSyncLog(store, {
      category: "feedback",
      message: `Analyst feedback (${verdict.toUpperCase()}${rule ? ` on "${rule.title}"` : ""}) by ${auth.user.email}: ${comment.slice(0, 90)}`,
      status: verdict === "discard" ? "warning" : "success",
      actor: auth.user.email,
    })
    return { feedback, ruleAdjusted: rule?.title }
  })
  if (!saved) return jsonError(`That ${targetType} no longer exists.`, 404)
  return NextResponse.json(saved, { status: 201 })
}
