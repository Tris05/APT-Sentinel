"use client"

import { useState } from "react"
import { describeIngest } from "@/components/dashboard/ingest-panel"
import { ActionButton, Field, inputClass, Notice, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api } from "@/lib/client-api"
import type { IngestResult } from "@/lib/ingest"
import { normalizeEvent } from "@/lib/normalize"
import { cn } from "@/lib/utils"

interface Hit {
  id: string
  index: string
  source: Record<string, unknown>
}

function summarize(hit: Hit) {
  const { event } = normalizeEvent(hit)
  if (!event) return null
  return {
    time: new Date(event.timestamp).toLocaleString(),
    host: event.deviceId,
    category: event.category,
    detail:
      event.commandLine ||
      event.processName ||
      event.registryPath ||
      event.filePath ||
      event.destinationDomain ||
      event.destinationIp ||
      event.message ||
      "",
  }
}

export function ElasticPanel({ onIngested }: { onIngested: () => Promise<void> }) {
  const [url, setUrl] = useState("")
  const [apiKey, setApiKey] = useState("")
  const [index, setIndex] = useState("")
  const [query, setQuery] = useState("process.name:powershell.exe")
  const [result, setResult] = useState<{ total: number; hits: Hit[] } | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState(false)

  async function search() {
    setBusy(true)
    setNotice(null)
    setResult(null)
    const { data, error } = await api<{ total: number; hits: Hit[] }>("/api/elastic/query", {
      method: "POST",
      body: { elasticUrl: url.trim(), apiKey: apiKey.trim(), index: index.trim(), query: query.trim() },
    })
    if (data) setResult(data)
    else setNotice({ tone: "error", text: error })
    setBusy(false)
  }

  async function evaluateHits() {
    if (!result) return
    setBusy(true)
    const { data, error } = await api<IngestResult>("/api/telemetry/ingest", {
      method: "POST",
      body: { events: result.hits },
    })
    if (data) {
      setNotice(describeIngest(data))
      await onIngested()
    } else {
      setNotice({ tone: "error", text: error })
    }
    setBusy(false)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Elasticsearch live search</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            void search()
          }}
        >
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Endpoint">
              <input
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="Leave empty to use ELASTICSEARCH_URL"
                className={inputClass}
              />
            </Field>
            <Field label="API key for this endpoint">
              <input
                type="password"
                autoComplete="off"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                disabled={!url.trim()}
                placeholder={url.trim() ? "Optional" : "Taken from the server settings"}
                className={inputClass}
              />
            </Field>
            <Field label="Index pattern">
              <input
                value={index}
                onChange={(e) => setIndex(e.target.value)}
                placeholder="logs-*,winlogbeat-*,filebeat-*"
                className={inputClass}
              />
            </Field>
          </div>
          <div className="flex items-end gap-2">
            <Field label="Search (Lucene syntax)" className="flex-1">
              <input value={query} onChange={(e) => setQuery(e.target.value)} className={cn(inputClass, "font-mono")} />
            </Field>
            <ActionButton type="submit" disabled={busy}>
              {busy ? "Working..." : "Search"}
            </ActionButton>
          </div>
        </form>

        <div className="mt-4 space-y-3">
          <Notice notice={notice} />
          {result && (
            <>
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="text-muted-foreground">
                  {result.total === 0
                    ? "No documents matched."
                    : `Showing the latest ${result.hits.length} of ${result.total} matching documents.`}
                </span>
                {result.hits.length > 0 && (
                  <ActionButton variant="primary" onClick={evaluateHits} disabled={busy}>
                    Evaluate these against active rules
                  </ActionButton>
                )}
              </div>
              {result.hits.length > 0 && (
                <div className="max-h-72 overflow-auto rounded-md border">
                  <table className="w-full text-xs">
                    <thead className="bg-muted/40 text-left">
                      <tr className="border-b">
                        <th className="px-3 py-2">Time</th>
                        <th className="px-3 py-2">Host</th>
                        <th className="px-3 py-2">Category</th>
                        <th className="px-3 py-2">Activity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.hits.map((hit) => {
                        const row = summarize(hit)
                        return (
                          <tr key={`${hit.index}/${hit.id}`} className="border-b align-top last:border-0">
                            <td className="whitespace-nowrap px-3 py-2 text-muted-foreground">{row?.time ?? "–"}</td>
                            <td className="px-3 py-2 font-mono">{row?.host ?? "–"}</td>
                            <td className="px-3 py-2">{row?.category ?? "Not recognized"}</td>
                            <td className="px-3 py-2">
                              <details>
                                <summary className="cursor-pointer break-all font-mono">{row?.detail || hit.id}</summary>
                                <pre className="mt-2 max-w-3xl whitespace-pre-wrap break-all text-muted-foreground">
                                  {JSON.stringify(hit.source, null, 2)}
                                </pre>
                              </details>
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </div>
      </CardContent>
    </Card>
  )
}
