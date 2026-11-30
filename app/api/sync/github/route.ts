import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { fetchAndCompileGithubSigmaRules } from "@/lib/feeds"
import { appendSyncLog, updateStore } from "@/lib/store"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json().catch(() => ({}))) as {
      repo?: string
      directory?: string
      limit?: number
    }

    const syncResult = await fetchAndCompileGithubSigmaRules({
      repo: body.repo?.trim() || undefined,
      directory: body.directory?.trim() || undefined,
      limit: body.limit,
    })

    const summary = await updateStore((store) => {
      let addedCount = 0
      let updatedCount = 0

      for (const incoming of syncResult.addedRules) {
        const existingIdx = store.rules.findIndex((r) => r.id === incoming.id)
        if (existingIdx >= 0) {
          store.rules[existingIdx] = {
            ...store.rules[existingIdx],
            ...incoming,
            confidenceModifier: store.rules[existingIdx].confidenceModifier,
            createdAt: store.rules[existingIdx].createdAt,
          }
          updatedCount++
        } else {
          store.rules.unshift(incoming)
          addedCount++
        }
      }

      store.lastGithubSyncAt = new Date().toISOString()

      appendSyncLog(store, {
        category: "github-sync",
        message: `GitHub Sync (${syncResult.repo}/${syncResult.directory}): fetched ${syncResult.fetchedCount} Sigma file(s), compiled & added ${addedCount}, updated ${updatedCount}${
          syncResult.errors.length > 0 ? ` (${syncResult.errors.length} skipped)` : ""
        }.`,
        status: addedCount + updatedCount > 0 ? "success" : "warning",
        actor: auth.session.email,
      })

      return {
        repo: syncResult.repo,
        directory: syncResult.directory,
        fetchedCount: syncResult.fetchedCount,
        addedCount,
        updatedCount,
        rules: syncResult.addedRules,
        errors: syncResult.errors,
        syncedAt: store.lastGithubSyncAt,
      }
    })

    return NextResponse.json(summary)
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err)
    await updateStore((store) => {
      appendSyncLog(store, {
        category: "github-sync",
        message: `GitHub Sigma sync failed: ${message}`,
        status: "error",
        actor: auth.session.email,
      })
    })
    return NextResponse.json({ error: message }, { status: 502 })
  }
}
