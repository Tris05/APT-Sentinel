import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { addCollector, MAX_COLLECTORS, publicCollector } from "@/lib/collectors"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"

export async function GET() {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse
  return NextResponse.json({ collectors: ((await readStore()).collectors ?? []).map(publicCollector) })
}

/** Creates a collector. Its token is in this response only. */
export async function POST(request: Request) {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ name: string }>(request)
  const name = typeof body?.name === "string" ? body.name.trim().slice(0, 80) : ""
  if (!name) return jsonError("Give the collector a name, such as the computer it runs on.", 400)

  const created = await updateStore((store) => {
    if ((store.collectors?.length ?? 0) >= MAX_COLLECTORS) return null
    const result = addCollector(store, name, auth.user.email)
    appendSyncLog(store, {
      category: "collector",
      message: `Collector "${name}" added.`,
      status: "success",
      actor: auth.user.email,
    })
    return result
  })
  if (!created) return jsonError(`There can be at most ${MAX_COLLECTORS} collectors. Remove one first.`, 409)
  return NextResponse.json({ collector: publicCollector(created.collector), token: created.token }, { status: 201 })
}
