import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { FeedbackEntry } from "@/lib/types"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as {
      verdict?: "approve" | "discard" | "tune"
      targetType?: "rule" | "detection" | "general"
      targetId?: string
      comment?: string
    }

    const comment = (body.comment || "").trim()
    if (!comment) {
      return NextResponse.json({ error: "Feedback comment is required." }, { status: 400 })
    }

    const verdict =
      body.verdict === "discard" || body.verdict === "tune" ? body.verdict : "approve"
    const targetType =
      body.targetType === "rule" || body.targetType === "detection" ? body.targetType : "general"

    const saved = await updateStore((store) => {
      const entry: FeedbackEntry = {
        id: `fb-${crypto.randomUUID().slice(0, 8)}`,
        targetType,
        targetId: body.targetId?.trim() || undefined,
        verdict,
        comment,
        analystEmail: auth.session.email,
        createdAt: new Date().toISOString(),
      }
      store.feedback.unshift(entry)

      let ruleAdjusted: string | undefined
      if (targetType === "rule" && entry.targetId) {
        const rule = store.rules.find((r) => r.id === entry.targetId)
        if (rule) {
          if (verdict === "approve") {
            rule.confidenceModifier = Math.min(15, rule.confidenceModifier + 3)
            rule.status = "active"
          } else if (verdict === "discard") {
            rule.status = "deprecated"
          } else if (verdict === "tune") {
            rule.confidenceModifier = Math.max(-25, rule.confidenceModifier - 3)
          }
          rule.updatedAt = new Date().toISOString()
          ruleAdjusted = rule.title
        }
      }

      appendSyncLog(store, {
        category: "feedback",
        message: `Analyst feedback (${verdict.toUpperCase()}${ruleAdjusted ? ` on "${ruleAdjusted}"` : ""}) by ${auth.session.email}: ${comment.slice(0, 90)}`,
        status: verdict === "discard" ? "warning" : "success",
        actor: auth.session.email,
      })

      return { feedback: entry, ruleAdjusted }
    })

    return NextResponse.json(saved, { status: 201 })
  } catch {
    return NextResponse.json({ error: "Invalid feedback payload." }, { status: 400 })
  }
}
