import { NextResponse } from "next/server"
import { jsonError, requireApiUser } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"

/** Removes a collector, so its token stops working at once. Its events stay. */
export async function DELETE(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse

  const { id } = await params
  const removed = await updateStore((store) => {
    const collector = store.collectors?.find((c) => c.id === id)
    if (!collector) return false
    store.collectors = store.collectors!.filter((c) => c.id !== id)
    appendSyncLog(store, {
      category: "collector",
      message: `Collector "${collector.name}" removed.`,
      status: "warning",
      actor: auth.user.email,
    })
    return true
  })
  return removed ? NextResponse.json({ ok: true }) : jsonError("Collector not found.", 404)
}
