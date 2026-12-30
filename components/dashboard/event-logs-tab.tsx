"use client"

import { Fragment, useCallback, useEffect, useRef, useState } from "react"
import { CollectorsCard } from "@/components/dashboard/collectors-card"
import { ActionButton, inputClass, Notice, Tag, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type ClientUser } from "@/lib/client-api"
import { TELEMETRY_CATEGORIES, type TelemetryEvent } from "@/lib/types"
import { cn } from "@/lib/utils"

interface SearchResponse {
  events: TelemetryEvent[]
  nextCursor?: string
  partial: boolean
  size: { days: number; bytes: number; oldestDay?: string }
}

const RANGES: Array<[number, string]> = [
  [1, "Last hour"],
  [24, "Last 24 hours"],
  [168, "Last 7 days"],
  [0, "Everything stored"],
]

function describeEvent(e: TelemetryEvent): string {
  const parts = [
    e.commandLine || e.imagePath || e.processName,
    e.registryPath,
    e.filePath || e.fileName,
    e.url || e.destinationDomain,
    e.destinationIp && `to ${e.destinationIp}${e.destinationPort ? `:${e.destinationPort}` : ""}`,
    e.sourceIp && `from ${e.sourceIp}`,
    e.attachmentName,
    e.taskName,
    e.message,
  ].filter(Boolean)
  return parts.slice(0, 2).join(" · ") || e.eventAction || e.eventProvider || "No details"
}

function formatSize(bytes: number): string {
  return bytes < 1024 * 1024 ? `${Math.ceil(bytes / 1024)} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

export function EventLogsTab({ user }: { user: ClientUser | null }) {
  const [query, setQuery] = useState("")
  const [category, setCategory] = useState("")
  const [hours, setHours] = useState(24)
  const [result, setResult] = useState<SearchResponse | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState(false)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const latest = useRef(0)

  const search = useCallback(
    async (filters: { query: string; category: string; hours: number }, cursor?: string) => {
      const request = ++latest.current
      setBusy(true)
      setNotice(null)
      const params = new URLSearchParams({ q: filters.query, category: filters.category, hours: String(filters.hours) })
      if (cursor) params.set("cursor", cursor)
      const { data, error } = await api<SearchResponse>(`/api/events?${params}`)
      // A slow answer must not replace the result of a newer search.
      if (request !== latest.current) return
      if (data) {
        setResult((current) => (cursor && current ? { ...data, events: [...current.events, ...data.events] } : data))
        if (data.partial) {
          setNotice({ tone: "warn", text: "The search stopped before reading everything. Pick a shorter time range." })
        }
      } else {
        setNotice({ tone: "error", text: error })
      }
      setBusy(false)
    },
    [],
  )

  useEffect(() => {
    void search({ query: "", category: "", hours: 24 })
  }, [search])

  const filters = { query, category, hours }

  return (
    <div className="space-y-6">
      <CollectorsCard user={user} />
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Search events</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <form
            className="flex flex-wrap gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void search(filters)
            }}
          >
            <input
              type="search"
              aria-label="Search events"
              placeholder="powershell alice"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className={cn(inputClass, "min-w-0 flex-1 basis-64 font-mono")}
            />
            <select
              aria-label="Category"
              value={category}
              onChange={(e) => {
                setCategory(e.target.value)
                void search({ ...filters, category: e.target.value })
              }}
              className={cn(inputClass, "w-auto")}
            >
              <option value="">All categories</option>
              {TELEMETRY_CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <select
              aria-label="Time range"
              value={hours}
              onChange={(e) => {
                setHours(Number(e.target.value))
                void search({ ...filters, hours: Number(e.target.value) })
              }}
              className={cn(inputClass, "w-auto")}
            >
              {RANGES.map(([value, label]) => (
                <option key={value} value={value}>
                  {label}
                </option>
              ))}
            </select>
            <ActionButton type="submit" variant="primary" disabled={busy}>
              {busy ? "Searching..." : "Search"}
            </ActionButton>
          </form>
          <p className="text-[11px] text-muted-foreground">
            Type words that must all appear, or a rule query such as{" "}
            <code className="font-mono">{'process where process.name == "powershell.exe"'}</code>.
          </p>
          <Notice notice={notice} />
          <div className="overflow-auto rounded-md border">
            <table className="w-full text-xs">
              <thead className="bg-muted/40 text-left">
                <tr className="border-b">
                  {["Time", "Category", "Computer", "User", "Activity"].map((h) => (
                    <th key={h} className="px-3 py-2">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {result?.events.length === 0 && (
                  <tr>
                    <td colSpan={5} className="px-3 py-6 text-sm text-muted-foreground">
                      {result.size.days === 0 ? "No events have been stored yet." : "No events match."}
                    </td>
                  </tr>
                )}
                {result?.events.map((e) => {
                  const expanded = expandedId === e.id
                  return (
                    <Fragment key={e.id}>
                      <tr className="border-b align-top">
                        <td className="whitespace-nowrap px-3 py-2">{new Date(e.timestamp).toLocaleString()}</td>
                        <td className="px-3 py-2">
                          <Tag>{e.category}</Tag>
                          {e.eventCode !== undefined && <span className="ml-1.5 text-muted-foreground">{e.eventCode}</span>}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 font-mono">{e.deviceId}</td>
                        <td className="break-all px-3 py-2">{e.userId}</td>
                        <td className="min-w-72 px-3 py-2">
                          <button
                            type="button"
                            aria-expanded={expanded}
                            onClick={() => setExpandedId(expanded ? null : e.id)}
                            className="line-clamp-2 break-all text-left font-mono hover:text-primary"
                          >
                            {describeEvent(e)}
                          </button>
                        </td>
                      </tr>
                      {expanded && (
                        <tr className="border-b bg-muted/20">
                          <td colSpan={5} className="p-3">
                            <pre className="max-h-96 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px]">
                              {JSON.stringify(e, null, 2)}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 text-[11px] text-muted-foreground">
            <span>
              {result && result.size.days > 0 && `${formatSize(result.size.bytes)} stored, back to ${result.size.oldestDay}`}
            </span>
            {result?.nextCursor && (
              <ActionButton disabled={busy} onClick={() => search(filters, result.nextCursor)}>
                Load older events
              </ActionButton>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
