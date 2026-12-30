import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { saveBlocklists } from "@/lib/blocklists"
import { FEEDS, type FeedChoices } from "@/lib/feed-catalog"
import { appendSyncLog, updateStore } from "@/lib/store"

/** Switches feeds on or off. Switching one off also removes what it added. */
export async function PUT(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ feeds: FeedChoices }>(request)
  const requested = body?.feeds
  if (!requested || typeof requested !== "object") return jsonError("Provide the feeds to switch on or off.", 400)
  const changes = Object.entries(requested)
  if (changes.some(([id, on]) => !FEEDS.some((feed) => feed.id === id) || typeof on !== "boolean")) {
    return jsonError("Unknown feed or value.", 400)
  }

  await updateStore(async (store) => {
    store.intelFeeds = { ...store.intelFeeds, ...requested }
    const off = FEEDS.filter((feed) => requested[feed.id] === false)
    if (off.length > 0) {
      const ids = new Set<string>(off.map((feed) => feed.id))
      store.intelIndicators = store.intelIndicators.filter((i) => !ids.has(i.source))
      store.intelVersions = Object.fromEntries(Object.entries(store.intelVersions ?? {}).filter(([id]) => !ids.has(id)))
      if (off.some((feed) => feed.kind === "blocklist")) {
        await saveBlocklists((file) => {
          for (const feed of off) delete file[feed.id]
        })
      }
    }
    appendSyncLog(store, {
      category: "settings",
      message: `Threat feeds changed: ${changes.map(([id, on]) => `${id} ${on ? "on" : "off"}`).join(", ")}.`,
      status: "info",
      actor: auth.user.email,
    })
  })
  return NextResponse.json({ ok: true })
}
