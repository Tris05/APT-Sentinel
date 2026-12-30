import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { SentinelStoreData, UserRole } from "@/lib/types"

type Params = { params: Promise<{ id: string }> }

const isLastAdmin = (store: SentinelStoreData, id: string) =>
  !store.users.some((u) => u.role === "admin" && u.id !== id)

export async function PATCH(request: Request, { params }: Params) {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse
  const { id } = await params
  const body = await readJsonObject<{ role: UserRole }>(request)
  const role = body?.role
  if (role !== "admin" && role !== "analyst") return jsonError('Role must be "admin" or "analyst".', 400)

  const result = await updateStore((store) => {
    const user = store.users.find((u) => u.id === id)
    if (!user) return "missing"
    if (role !== "admin" && user.role === "admin" && isLastAdmin(store, id)) return "last-admin"
    user.role = role
    appendSyncLog(store, {
      category: "account",
      message: `${user.email} is now ${role === "admin" ? "an administrator" : "an analyst"}.`,
      status: "info",
      actor: auth.user.email,
    })
    return "ok"
  })
  if (result === "missing") return jsonError("User not found.", 404)
  if (result === "last-admin") return jsonError("At least one administrator is required.", 409)
  return NextResponse.json({ ok: true })
}

export async function DELETE(_request: Request, { params }: Params) {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse
  const { id } = await params
  if (id === auth.user.id) return jsonError("You cannot remove your own account.", 409)

  const removed = await updateStore((store) => {
    const user = store.users.find((u) => u.id === id)
    if (!user) return false
    store.users = store.users.filter((u) => u.id !== id)
    appendSyncLog(store, {
      category: "account",
      message: `${user.email} was removed.`,
      status: "warning",
      actor: auth.user.email,
    })
    return true
  })
  if (!removed) return jsonError("User not found.", 404)
  return NextResponse.json({ ok: true })
}
