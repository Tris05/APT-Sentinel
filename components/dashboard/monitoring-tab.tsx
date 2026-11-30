"use client"

import { Fragment, useCallback, useEffect, useState } from "react"
import { AspectRatio } from "@/components/ui/aspect-ratio"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import type { DetectionRecord, DetectionStatus, EmailOutboxEntry } from "@/lib/types"

const DEFAULT_TELEMETRY_JSON = JSON.stringify(
  {
    category: "process",
    deviceId: "WIN-FINANCE-07",
    userId: "a.patel",
    eventCode: 1,
    processName: "powershell.exe",
    parentProcessName: "winword.exe",
    commandLine: "powershell.exe -EncodedCommand SQBFAFgAIABoAHQAdABwADoALwAvAG0AYQBsAGkAYwBpAG8AdQBzAC4AbgBlAHQ=",
  },
  null,
  2,
)

export function MonitoringDashboardTab() {
  const [rows, setRows] = useState<DetectionRecord[]>([])
  const [emailOutbox, setEmailOutbox] = useState<EmailOutboxEntry[]>([])
  const [stats, setStats] = useState({ activeRuleCount: 0, telemetryCount: 0, intelCount: 0 })
  const [loading, setLoading] = useState(true)
  const [q, setQ] = useState("")
  const [statusFilter, setStatusFilter] = useState<"ALL" | DetectionStatus>("ALL")
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [busyId, setBusyId] = useState<string | null>(null)

  // Telemetry ingestion state
  const [showIngest, setShowIngest] = useState(false)
  const [customEventJson, setCustomEventJson] = useState(DEFAULT_TELEMETRY_JSON)
  const [ingestStatus, setIngestStatus] = useState<string | null>(null)
  const [ingesting, setIngesting] = useState(false)

  // Live Elasticsearch query state
  const [elasticUrl, setElasticUrl] = useState("")
  const [elasticIndex, setElasticIndex] = useState("logs-*,winlogbeat-*")
  const [elasticQuery, setElasticQuery] = useState("process.name: powershell.exe")
  const [elasticResult, setElasticResult] = useState<string | null>(null)
  const [queryingElastic, setQueryingElastic] = useState(false)

  const loadDetections = useCallback(async () => {
    try {
      const res = await fetch("/api/detections", { cache: "no-store" })
      if (!res.ok) return
      const data = (await res.json()) as {
        detections: DetectionRecord[]
        emailOutbox: EmailOutboxEntry[]
        activeRuleCount: number
        telemetryCount: number
        intelCount: number
      }
      setRows(data.detections || [])
      setEmailOutbox(data.emailOutbox || [])
      setStats({
        activeRuleCount: data.activeRuleCount || 0,
        telemetryCount: data.telemetryCount || 0,
        intelCount: data.intelCount || 0,
      })
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadDetections()
  }, [loadDetections])

  useEffect(() => {
    if (!autoRefresh) return
    const id = setInterval(() => {
      loadDetections()
    }, 10000)
    return () => clearInterval(id)
  }, [autoRefresh, loadDetections])

  async function updateDetectionStatus(id: string, action: "resolve" | "flag_fp" | "investigate") {
    setBusyId(id)
    try {
      const res = await fetch(`/api/detections/${id}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ action }),
      })
      if (res.ok) {
        const data = (await res.json()) as { detection: DetectionRecord }
        setRows((prev) => prev.map((r) => (r.id === id ? data.detection : r)))
      }
    } finally {
      setBusyId(null)
    }
  }

  async function sendAlertEmail(id: string) {
    setBusyId(id)
    try {
      const res = await fetch("/api/alerts/email", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ detectionId: id }),
      })
      if (res.ok) {
        await loadDetections()
      }
    } finally {
      setBusyId(null)
    }
  }

  async function ingestTelemetry(useSampleBatch: boolean) {
    setIngesting(true)
    setIngestStatus(null)
    try {
      let payload: Record<string, unknown> = { useSampleBatch: true }
      if (!useSampleBatch) {
        const parsed = JSON.parse(customEventJson)
        payload = { events: Array.isArray(parsed) ? parsed : [parsed] }
      }
      const res = await fetch("/api/telemetry/ingest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      })
      const data = (await res.json()) as {
        error?: string
        evaluatedEvents?: number
        rulesChecked?: number
        detectionsTriggered?: number
        emailsDispatched?: number
      }
      if (!res.ok) {
        setIngestStatus(`Error: ${data.error || "Ingestion failed"}`)
      } else {
        setIngestStatus(
          `Evaluated ${data.evaluatedEvents} event(s) against ${data.rulesChecked} active rule(s): triggered ${data.detectionsTriggered} detection(s) and dispatched ${data.emailsDispatched} alert email(s).`,
        )
        await loadDetections()
      }
    } catch (err) {
      setIngestStatus(`Invalid JSON payload: ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      setIngesting(false)
    }
  }

  async function runElasticQuery() {
    setQueryingElastic(true)
    setElasticResult(null)
    try {
      const res = await fetch("/api/elastic/query", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          elasticUrl: elasticUrl.trim() || undefined,
          index: elasticIndex.trim() || undefined,
          query: elasticQuery.trim() || "*",
        }),
      })
      const data = await res.json()
      setElasticResult(JSON.stringify(data, null, 2))
    } catch (err) {
      setElasticResult(`Request error: ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      setQueryingElastic(false)
    }
  }

  const filtered = rows.filter((r) => {
    if (statusFilter !== "ALL" && r.status !== statusFilter) return false
    const t = q.toLowerCase()
    return (
      r.attackName.toLowerCase().includes(t) ||
      r.phase.toLowerCase().includes(t) ||
      r.deviceId.toLowerCase().includes(t) ||
      r.summary.toLowerCase().includes(t) ||
      r.id.toLowerCase().includes(t)
    )
  })

  function StatusPill({ status }: { status: DetectionStatus }) {
    const color =
      status === "Active"
        ? "bg-green-600 text-white"
        : status === "Resolved"
          ? "bg-blue-600 text-white"
          : status === "False Positive"
            ? "bg-zinc-600 text-white"
            : "bg-amber-500 text-black"
    return (
      <span className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium ${color}`}>
        {status}
      </span>
    )
  }

  function ConfidenceBar({ value }: { value: number }) {
    const clamped = Math.max(0, Math.min(100, value))
    return (
      <div className="w-28">
        <div className="h-2 rounded bg-muted/60 overflow-hidden">
          <div className="h-full bg-blue-600" style={{ width: `${clamped}%` }} />
        </div>
        <div className="mt-1 text-[11px] text-muted-foreground">{clamped}%</div>
      </div>
    )
  }

  return (
    <div className="space-y-6">
      {/* Live metrics bar */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <Card>
          <CardContent className="pt-4 pb-4">
            <div className="text-xs text-muted-foreground">Active Detections</div>
            <div className="text-2xl font-semibold mt-1">
              {rows.filter((r) => r.status === "Active").length}
            </div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 pb-4">
            <div className="text-xs text-muted-foreground">Active Engine Rules</div>
            <div className="text-2xl font-semibold mt-1">{stats.activeRuleCount}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 pb-4">
            <div className="text-xs text-muted-foreground">Telemetry Events Evaluated</div>
            <div className="text-2xl font-semibold mt-1">{stats.telemetryCount}</div>
          </CardContent>
        </Card>
        <Card>
          <CardContent className="pt-4 pb-4">
            <div className="text-xs text-muted-foreground">Alert Emails Logged</div>
            <div className="text-2xl font-semibold mt-1">{emailOutbox.length}</div>
          </CardContent>
        </Card>
      </div>

      {/* Controls */}
      <div className="flex flex-col lg:flex-row items-start lg:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2 w-full lg:w-auto">
          <img src="/images/icons/realtime-monitoring-icon.jpg" alt="Monitoring" className="h-9 w-9 rounded" />
          <input
            type="search"
            aria-label="Filter detections by attack, phase, device, or summary"
            className="h-10 rounded-md border bg-background px-3 w-full md:w-72 text-sm"
            placeholder="Search by ID, attack, phase, device, summary"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select
            aria-label="Filter by alert status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "ALL" | DetectionStatus)}
            className="h-10 rounded-md border bg-background px-3 text-sm"
          >
            <option value="ALL">All Statuses</option>
            <option value="Active">Active</option>
            <option value="Investigating">Investigating</option>
            <option value="Resolved">Resolved</option>
            <option value="False Positive">False Positive</option>
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => ingestTelemetry(true)}
            disabled={ingesting}
            className="inline-flex h-9 items-center rounded-md bg-blue-600 px-3 text-xs font-medium text-white hover:bg-blue-700 disabled:opacity-50"
          >
            {ingesting ? "Scanning..." : "Run Sample Attack-Chain Scan"}
          </button>
          <button
            type="button"
            onClick={() => setShowIngest((v) => !v)}
            className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent"
          >
            {showIngest ? "Hide Custom Log Ingest" : "Ingest Custom Telemetry"}
          </button>
          <label className="text-sm flex items-center gap-2 ml-2">
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            Auto-poll (10s)
          </label>
        </div>
      </div>

      {ingestStatus && (
        <div className="rounded-md border bg-muted/40 px-4 py-2.5 text-sm">
          {ingestStatus}
        </div>
      )}

      {showIngest && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Custom Telemetry Event Ingestion (Real Rule Engine + RAG)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-xs text-muted-foreground">
              Paste a single telemetry event or JSON array. The detection engine evaluates it against all active rules, correlates with pulled threat intel IOCs, and synthesizes a clause-aware RAG summary.
            </p>
            <textarea
              value={customEventJson}
              onChange={(e) => setCustomEventJson(e.target.value)}
              className="w-full min-h-[160px] rounded-md border bg-background p-3 font-mono text-xs"
            />
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => ingestTelemetry(false)}
                disabled={ingesting}
                className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-xs text-primary-foreground disabled:opacity-50"
              >
                {ingesting ? "Evaluating..." : "Evaluate Telemetry"}
              </button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Detections Table */}
      <div className="overflow-auto rounded-lg border">
        <table className="w-full text-sm">
          <thead className="text-left bg-muted/40">
            <tr className="border-b">
              <th className="py-2 px-3">Attack / Rule</th>
              <th className="py-2 px-3">Phase</th>
              <th className="py-2 px-3">Device ID</th>
              <th className="py-2 px-3">Confidence</th>
              <th className="py-2 px-3">Summary (RAG-based)</th>
              <th className="py-2 px-3">Status</th>
              <th className="py-2 px-3">Email</th>
              <th className="py-2 px-3">Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading && (
              <tr>
                <td className="py-6 px-3 text-muted-foreground" colSpan={8}>
                  Loading persisted detections...
                </td>
              </tr>
            )}
            {!loading &&
              filtered.map((r) => (
                <Fragment key={r.id}>
                  <tr className="border-b align-top">
                    <td className="py-2.5 px-3">
                      <div className="font-medium">{r.attackName}</div>
                      <div className="text-[11px] font-mono text-muted-foreground">{r.id}</div>
                    </td>
                    <td className="py-2.5 px-3">{r.phase}</td>
                    <td className="py-2.5 px-3 font-mono text-[12px]">{r.deviceId}</td>
                    <td className="py-2.5 px-3">
                      <ConfidenceBar value={r.confidence} />
                    </td>
                    <td className="py-2.5 px-3 max-w-md">
                      <p>{r.summary}</p>
                      <button
                        type="button"
                        onClick={() => setExpandedId(expandedId === r.id ? null : r.id)}
                        className="mt-1 text-[11px] text-blue-500 hover:underline"
                      >
                        {expandedId === r.id
                          ? "Hide RAG Evidence"
                          : `Inspect RAG Citations (${r.ragCitations?.length || 0})`}
                      </button>
                    </td>
                    <td className="py-2.5 px-3">
                      <StatusPill status={r.status} />
                    </td>
                    <td className="py-2.5 px-3">
                      {r.emailSent ? (
                        <span className="text-xs text-green-500 font-medium">Sent</span>
                      ) : (
                        <button
                          type="button"
                          disabled={busyId === r.id}
                          onClick={() => sendAlertEmail(r.id)}
                          className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                        >
                          Send Alert
                        </button>
                      )}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <button
                          type="button"
                          onClick={() => updateDetectionStatus(r.id, "resolve")}
                          className="inline-flex h-8 items-center rounded-md bg-primary px-2.5 text-xs text-primary-foreground disabled:opacity-50"
                          disabled={r.status === "Resolved" || busyId === r.id}
                        >
                          Resolve
                        </button>
                        <button
                          type="button"
                          onClick={() => updateDetectionStatus(r.id, "flag_fp")}
                          className="inline-flex h-8 items-center rounded-md border px-2.5 text-xs disabled:opacity-50"
                          disabled={r.status === "False Positive" || busyId === r.id}
                        >
                          Flag FP
                        </button>
                      </div>
                    </td>
                  </tr>
                  {expandedId === r.id && (
                    <tr className="border-b bg-muted/20">
                      <td colSpan={8} className="p-4">
                        <div className="text-xs space-y-2">
                          <div className="flex flex-wrap gap-3 text-muted-foreground">
                            <span>
                              Mode: <strong className="text-foreground">{r.ragMode}</strong>
                            </span>
                            <span>
                              Rule ID: <code className="text-foreground">{r.ruleId}</code>
                            </span>
                            {r.resolvedBy && (
                              <span>
                                Last triaged by: <strong className="text-foreground">{r.resolvedBy}</strong>
                              </span>
                            )}
                          </div>
                          {r.matchedClauses.length > 0 && (
                            <div>
                              <span className="font-medium">Matched Clauses:</span>
                              <ul className="list-disc pl-5 mt-1 font-mono text-[11px]">
                                {r.matchedClauses.map((c, idx) => (
                                  <li key={idx}>{c}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                          {r.ragCitations && r.ragCitations.length > 0 && (
                            <div>
                              <span className="font-medium">Retrieved RAG Context Citations:</span>
                              <ul className="mt-1 space-y-1">
                                {r.ragCitations.map((cit, idx) => (
                                  <li key={idx} className="rounded border bg-background/70 px-2.5 py-1.5">
                                    <span className="font-semibold">[{cit.label}]</span>{" "}
                                    <span className="text-muted-foreground">{cit.excerpt}</span>
                                  </li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      </td>
                    </tr>
                  )}
                </Fragment>
              ))}
            {!loading && filtered.length === 0 && (
              <tr>
                <td className="py-6 px-3 text-muted-foreground" colSpan={8}>
                  No detections match your filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Email Outbox Log */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Alert Email Notification Outbox</CardTitle>
        </CardHeader>
        <CardContent>
          {emailOutbox.length === 0 ? (
            <p className="text-sm text-muted-foreground">No alert emails dispatched yet.</p>
          ) : (
            <div className="space-y-2 max-h-60 overflow-auto">
              {emailOutbox.slice(0, 8).map((mail) => (
                <div key={mail.id} className="rounded-md border p-3 text-xs space-y-1">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">{mail.subject}</span>
                    <span className="rounded bg-secondary px-2 py-0.5 text-[11px]">
                      {mail.deliveryMode} · {mail.status}
                    </span>
                  </div>
                  <div className="text-muted-foreground">
                    To: {mail.to} · {new Date(mail.sentAt).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>

      {/* Live Elasticsearch Query Runner + Embedded Kibana Dashboard */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Live Elasticsearch Query & Embedded Kibana Dashboard</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid md:grid-cols-3 gap-3">
            <input
              type="url"
              value={elasticUrl}
              onChange={(e) => setElasticUrl(e.target.value)}
              placeholder="Elasticsearch URL (optional if ELASTICSEARCH_URL env set)"
              className="h-9 rounded-md border bg-background px-3 text-xs"
            />
            <input
              type="text"
              value={elasticIndex}
              onChange={(e) => setElasticIndex(e.target.value)}
              placeholder="Index pattern (e.g. logs-*,winlogbeat-*)"
              className="h-9 rounded-md border bg-background px-3 text-xs"
            />
            <div className="flex gap-2">
              <input
                type="text"
                value={elasticQuery}
                onChange={(e) => setElasticQuery(e.target.value)}
                placeholder="KQL / Lucene query"
                className="h-9 flex-1 rounded-md border bg-background px-3 text-xs font-mono"
              />
              <button
                type="button"
                onClick={runElasticQuery}
                disabled={queryingElastic}
                className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
              >
                {queryingElastic ? "Running..." : "Query ES"}
              </button>
            </div>
          </div>
          {elasticResult && (
            <pre className="max-h-48 overflow-auto rounded-md border bg-muted/30 p-3 text-xs font-mono">
              {elasticResult}
            </pre>
          )}

          <div className="rounded-md border overflow-hidden bg-background">
            <AspectRatio ratio={16 / 9}>
              <iframe
                src="https://7db7064c4c614f899901378eb377db34.us-central1.gcp.cloud.es.io/app/dashboards#/view/fa329375-a529-4ee8-ba71-c970199d57e9?embed=true&_g=%28refreshInterval%3A%28pause%3A%21f%2Cvalue%3A10000%29%2Ctime%3A%28from%3Anow-90d%2Fd%2Cto%3Anow%29%29&show-top-menu=true&show-query-input=true&show-time-filter=true"
                width="100%"
                height="100%"
                loading="eager"
                style={{ border: 0 }}
              />
            </AspectRatio>
          </div>
          <p className="text-xs text-muted-foreground">
            If the Kibana iframe does not load due to Elastic Cloud authentication or CSP frame-ancestors, configure your live cluster in <code>.env.local</code> or use the Query ES tester above.
          </p>
        </CardContent>
      </Card>
    </div>
  )
}
