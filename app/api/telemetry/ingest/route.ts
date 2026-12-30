import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { bearerToken, findCollector } from "@/lib/collectors"
import { ingestEvents, MAX_EVENTS_PER_REQUEST } from "@/lib/ingest"

/** Accepts a signed-in analyst, or a collector with its token. */
export async function POST(request: Request) {
  const token = bearerToken(request)
  const collector = token ? await findCollector(token) : null
  if (token && !collector) return jsonError("This collector token is not valid. It may have been removed.", 401)
  let actor = `collector ${collector?.name}`
  if (!collector) {
    const auth = await requireApiUser()
    if (auth.errorResponse) return auth.errorResponse
    actor = auth.user.email
  }

  const body = await readJsonObject<{ events: unknown[]; autoEmailThreshold: number }>(request)
  const events = Array.isArray(body?.events) ? body.events : []
  // An empty list from a collector says that it is still running.
  if (events.length === 0 && !(collector && Array.isArray(body?.events))) return jsonError("Provide one or more telemetry events in the events array.", 400)
  if (events.length > MAX_EVENTS_PER_REQUEST) {
    return jsonError(`Send at most ${MAX_EVENTS_PER_REQUEST} events per request.`, 413)
  }
  const threshold = body?.autoEmailThreshold
  if (threshold !== undefined && (typeof threshold !== "number" || threshold < 0 || threshold > 100)) {
    return jsonError("autoEmailThreshold must be a number from 0 to 100.", 400)
  }

  const result = await ingestEvents(events, { actor, emailThreshold: threshold, collectorId: collector?.id })
  if (events.length > 0 && result.rejected.length === events.length) {
    const reasons = result.rejected.slice(0, 5).map((r) => `Event ${r.index + 1} ${r.error}`)
    return jsonError(`No event could be read. ${reasons.join(". ")}.`, 422, { rejected: result.rejected })
  }
  return NextResponse.json(result)
}
