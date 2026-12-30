"use client"

import { useState } from "react"
import { ActionButton, Notice, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api } from "@/lib/client-api"
import { aptIdToName } from "@/lib/data"
import { FEEDS } from "@/lib/feed-catalog"
import type { IntelIndicator, IntelSource } from "@/lib/types"

export interface FeedState {
  id: IntelSource
  on: boolean
  missingKey: boolean
  count: number
}

export function FeedsCard({
  feeds,
  indicators,
  lastPullAt,
  onChanged,
}: {
  feeds: FeedState[]
  indicators: IntelIndicator[]
  lastPullAt?: string
  onChanged: () => Promise<void>
}) {
  const [busy, setBusy] = useState<"pull" | IntelSource | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)

  async function pull() {
    setBusy("pull")
    setNotice(null)
    const { data, error } = await api<{
      errors: string[]
      sourcesSucceeded: string[]
      totalRetrieved: number
      blocklistEntries: number
      addedCount: number
    }>("/api/intel/pull", { method: "POST" })
    if (data) {
      const summary = `${data.sourcesSucceeded.length} feeds checked: ${data.totalRetrieved.toLocaleString()} indicators (${data.addedCount.toLocaleString()} new) and ${data.blocklistEntries.toLocaleString()} blocklist entries downloaded.`
      setNotice(
        data.errors.length > 0
          ? { tone: "warn", text: `${summary} Not available: ${data.errors.join("; ")}` }
          : { tone: "ok", text: summary },
      )
    } else {
      setNotice({ tone: "error", text: error })
    }
    await onChanged()
    setBusy(null)
  }

  async function toggle(id: IntelSource, on: boolean) {
    setBusy(id)
    const { error } = await api("/api/settings/intel-feeds", { method: "PUT", body: { feeds: { [id]: on } } })
    setNotice(error ? { tone: "error", text: error } : null)
    await onChanged()
    setBusy(null)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Threat intelligence</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <ActionButton variant="primary" onClick={pull} disabled={busy !== null}>
            {busy === "pull" ? "Pulling feeds..." : "Pull latest indicators"}
          </ActionButton>
          <span className="text-xs text-muted-foreground">
            {lastPullAt ? `Last pulled ${new Date(lastPullAt).toLocaleString()}` : "Not pulled yet"}
          </span>
        </div>
        <Notice notice={notice} />
        <ul className="grid gap-x-6 gap-y-2 sm:grid-cols-2">
          {FEEDS.map((feed) => {
            const state = feeds.find((f) => f.id === feed.id)
            return (
              <li key={feed.id}>
                <label className="flex items-start gap-2 text-xs">
                  <input
                    type="checkbox"
                    className="mt-0.5"
                    checked={Boolean(state?.on && !state.missingKey)}
                    disabled={busy !== null || state?.missingKey}
                    onChange={(e) => toggle(feed.id, e.target.checked)}
                  />
                  <span>
                    <span className="font-medium">{feed.label}</span>
                    {state && state.count > 0 && (
                      <span className="text-muted-foreground"> ({state.count.toLocaleString()})</span>
                    )}
                    <span className="block text-[11px] text-muted-foreground">
                      {state?.missingKey ? `Needs ${feed.requires}` : feed.description}
                    </span>
                  </span>
                </label>
              </li>
            )
          })}
        </ul>
        {indicators.length > 0 && (
          <details>
            <summary className="cursor-pointer text-xs font-medium">Newest indicators</summary>
            <div className="mt-2 max-h-64 space-y-2 overflow-auto text-xs">
              {indicators.map((item) => (
                <div key={item.id} className="rounded border p-2">
                  <div className="flex items-start justify-between gap-2">
                    <span className="break-all font-mono font-semibold">{item.value}</span>
                    <span className="shrink-0 rounded bg-secondary px-1.5 py-0.5 text-[10px]">
                      {item.source} · {item.severity}
                    </span>
                  </div>
                  <div className="mt-0.5 break-words text-muted-foreground">
                    {item.title}
                    {item.relatedApts.length > 0 && ` · ${item.relatedApts.map((id) => aptIdToName[id]).join(", ")}`}
                  </div>
                </div>
              ))}
            </div>
          </details>
        )}
      </CardContent>
    </Card>
  )
}
