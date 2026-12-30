import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { FeedInputError } from "@/lib/feeds"
import { runGithubSync } from "@/lib/jobs"

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ repo: string; directory: string; limit: number }>(request)
  try {
    return NextResponse.json(
      await runGithubSync({
        repo: typeof body?.repo === "string" ? body.repo : undefined,
        directory: typeof body?.directory === "string" ? body.directory : undefined,
        limit: typeof body?.limit === "number" ? body.limit : undefined,
        actor: auth.user.email,
      }),
    )
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    return jsonError(message, err instanceof FeedInputError ? 400 : 502)
  }
}
