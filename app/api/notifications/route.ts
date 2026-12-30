import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { readStore, updateStore } from "@/lib/store"

const MAX_ITEMS = 20

export async function GET() {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const store = await readStore()
  // A new account starts with nothing unread.
  const account = store.users.find((u) => u.id === auth.user.id)
  const seenAt = account?.notificationsSeenAt ?? account?.createdAt ?? ""
  const live = store.detections.filter((d) => d.dataOrigin !== "demo")
  return NextResponse.json({
    unread: live.filter((d) => d.createdAt > seenAt).length,
    items: live.slice(0, MAX_ITEMS).map((d) => ({
      id: d.id,
      title: d.attackName,
      ruleTitle: d.ruleTitle,
      deviceId: d.deviceId,
      confidence: d.confidence,
      createdAt: d.createdAt,
      unread: d.createdAt > seenAt,
    })),
  })
}

/** Marks everything up to the given detection time as seen. */
export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ seenAt: string }>(request)
  const time = Date.parse(String(body?.seenAt))
  if (Number.isNaN(time)) return jsonError("seenAt must be a date.", 400)
  // Never later than now, which would hide detections that do not exist yet.
  const seenAt = new Date(Math.min(time, Date.now())).toISOString()
  await updateStore((store) => {
    const user = store.users.find((u) => u.id === auth.user.id)
    if (user && !(user.notificationsSeenAt && user.notificationsSeenAt >= seenAt)) user.notificationsSeenAt = seenAt
  })
  return NextResponse.json({ ok: true })
}
