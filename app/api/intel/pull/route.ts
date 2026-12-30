import { NextResponse } from "next/server"
import { jsonError, requireApiUser } from "@/lib/auth-server"
import { runIntelPull } from "@/lib/jobs"

export async function POST() {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const summary = await runIntelPull(auth.user.email)
  if (summary.sourcesSucceeded.length === 0) {
    return jsonError(`All threat intel feeds failed: ${summary.errors.join("; ")}`, 502, summary)
  }
  return NextResponse.json(summary)
}
