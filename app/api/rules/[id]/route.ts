import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { RuleStatus } from "@/lib/types"

type Params = { params: Promise<{ id: string }> }

export async function PATCH(request: Request, { params }: Params) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse
  const { id } = await params
  const body = await readJsonObject<{ status: RuleStatus }>(request)
  const status = body?.status
  if (status !== "active" && status !== "deprecated") {
    return jsonError('Status must be "active" or "deprecated".', 400)
  }

  const rule = await updateStore((store) => {
    const found = store.rules.find((r) => r.id === id)
    if (!found) return null
    if (found.status !== status) {
      found.status = status
      found.updatedAt = new Date().toISOString()
      appendSyncLog(store, {
        category: "manual-rule",
        message: `Rule "${found.title}" was ${status === "active" ? "enabled" : "disabled"}.`,
        status: status === "active" ? "success" : "warning",
        actor: auth.user.email,
      })
    }
    return found
  })
  if (!rule) return jsonError("Rule not found.", 404)
  return NextResponse.json({ rule })
}

export async function DELETE(_request: Request, { params }: Params) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse
  const { id } = await params

  const outcome = await updateStore((store) => {
    const rule = store.rules.find((r) => r.id === id)
    if (!rule) return "missing"
    // The next sync would bring back a deleted upstream rule, and an upgrade a built-in one.
    if (rule.source !== "manual") return "managed"
    if (auth.user.role !== "admin" && rule.author !== auth.user.email) return "forbidden"
    store.rules = store.rules.filter((r) => r.id !== id)
    appendSyncLog(store, {
      category: "manual-rule",
      message: `Rule "${rule.title}" (${rule.id}) was deleted.`,
      status: "warning",
      actor: auth.user.email,
    })
    return "deleted"
  })
  if (outcome === "missing") return jsonError("Rule not found.", 404)
  if (outcome === "managed") return jsonError("Built-in and synced rules can be disabled, but not deleted.", 409)
  if (outcome === "forbidden") return jsonError("Only the rule's author or an administrator can delete it.", 403)
  return NextResponse.json({ ok: true })
}
