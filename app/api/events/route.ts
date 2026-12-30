import { NextResponse } from "next/server"
import { jsonError, requireApiUser } from "@/lib/auth-server"
import { EventQueryError, eventLogSize, searchEvents } from "@/lib/event-log"
import { TELEMETRY_CATEGORIES } from "@/lib/types"

export async function GET(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const params = new URL(request.url).searchParams
  const query = params.get("q") ?? ""
  const category = params.get("category") || undefined
  const hours = Number(params.get("hours") || 0)
  if (query.length > 4000) return jsonError("The search is too long.", 400)
  if (category && !(TELEMETRY_CATEGORIES as readonly string[]).includes(category)) return jsonError("Unknown category.", 400)
  if (!(hours >= 0 && hours <= 24 * 366)) return jsonError("Unknown time range.", 400)

  try {
    const [result, size] = await Promise.all([
      searchEvents({
        query,
        category,
        since: hours > 0 ? new Date(Date.now() - hours * 3_600_000).toISOString() : undefined,
        cursor: params.get("cursor") || undefined,
      }),
      eventLogSize(),
    ])
    return NextResponse.json({ ...result, size })
  } catch (err) {
    if (err instanceof EventQueryError) return jsonError(err.message, 422)
    throw err
  }
}
