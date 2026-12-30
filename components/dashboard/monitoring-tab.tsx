"use client"

import { useCallback, useEffect, useState } from "react"
import { DetectionsTable, type DetectionAction } from "@/components/dashboard/detections-table"
import { ElasticPanel } from "@/components/dashboard/elastic-panel"
import { IngestPanel } from "@/components/dashboard/ingest-panel"
import { ThreatPicture } from "@/components/dashboard/threat-picture"
import { ActionButton, Notice, Tag, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type ClientUser } from "@/lib/client-api"
import type { ExplainerStatus } from "@/lib/explainer"
import type { DetectionPicture } from "@/lib/picture"
import type { DetectionRecord, DetectionStatus, EmailOutboxEntry } from "@/lib/types"

interface MonitoringData {
  detections: DetectionRecord[]
  visualization: DetectionPicture
  emailOutbox: EmailOutboxEntry[]
  emailCounts: Record<EmailOutboxEntry["status"], number>
  telemetryCount: number
  activeRuleCount: number
  intelCount: number
  blocklistCount: number
  ai: ExplainerStatus
}

const POLL_MS = 10_000

function Metric({ label, value, note }: { label: string; value: number; note?: string }) {
  return (
    <Card className="lift">
      <CardContent className="pb-4 pt-4">
        <div className="text-xs text-muted-foreground">{label}</div>
        <div className="mt-1 text-2xl font-semibold tabular-nums">{value.toLocaleString()}</div>
        {note && <div className="mt-0.5 text-[11px] text-muted-foreground">{note}</div>}
      </CardContent>
    </Card>
  )
}

export function MonitoringDashboardTab({ user }: { user: ClientUser | null }) {
  const [data, setData] = useState<MonitoringData | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [search, setSearch] = useState("")
  const [statusFilter, setStatusFilter] = useState<"ALL" | DetectionStatus>("ALL")
  const [autoRefresh, setAutoRefresh] = useState(true)
  const [showIngest, setShowIngest] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)

  const load = useCallback(async () => {
    const result = await api<MonitoringData>("/api/detections")
    if (result.data) setData(result.data)
    setLoadError(result.error ?? null)
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    if (!autoRefresh) return
    const id = setInterval(() => {
      if (!document.hidden) void load()
    }, POLL_MS)
    return () => clearInterval(id)
  }, [autoRefresh, load])

  async function patchDetection(id: string, body: { action?: DetectionAction; analystNotes?: string }) {
    setBusyId(id)
    setNotice(null)
    const { error } = await api(`/api/detections/${id}`, { method: "PATCH", body })
    if (error) setNotice({ tone: "error", text: error })
    await load()
    setBusyId(null)
  }

  async function sendAlertEmail(id: string) {
    setBusyId(id)
    setNotice(null)
    const { data: sent, error } = await api<{ email: EmailOutboxEntry }>("/api/alerts/email", {
      method: "POST",
      body: { detectionId: id },
    })
    if (!sent) setNotice({ tone: "error", text: error })
    else if (sent.email.status === "sent") setNotice({ tone: "ok", text: `Alert sent to ${sent.email.to}.` })
    else if (sent.email.status === "failed") {
      setNotice({ tone: "error", text: `The mail server did not accept the alert: ${sent.email.error}` })
    } else {
      setNotice({
        tone: "warn",
        text: "SMTP is not configured, so the alert was recorded in the local outbox and nobody was emailed.",
      })
    }
    await load()
    setBusyId(null)
  }

  async function explain(id: string) {
    setNotice(null)
    const { error } = await api(`/api/detections/${id}/explain`, { method: "POST" })
    if (error) setNotice({ tone: "error", text: error })
    await load()
  }

  async function removeDemo() {
    const { data: removed, error } = await api<{ removed: number }>("/api/detections", { method: "DELETE" })
    setNotice(removed ? { tone: "ok", text: `Removed ${removed.removed} demo detections.` } : { tone: "error", text: error })
    await load()
  }

  const rows = data?.detections ?? []
  const live = rows.filter((r) => r.dataOrigin !== "demo")
  const hasDemo = live.length < rows.length
  const term = search.trim().toLowerCase()
  const filtered = rows.filter(
    (r) =>
      (statusFilter === "ALL" || r.status === statusFilter) &&
      [r.id, r.attackName, r.ruleTitle, r.phase, r.deviceId, r.summary, r.analystNotes, ...(r.mitreTechniques ?? [])].some(
        (value) => value?.toLowerCase().includes(term),
      ),
  )
  const undelivered = data ? data.emailCounts.queued + data.emailCounts.failed : 0

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <Metric
          label="Active detections"
          value={live.filter((r) => r.status === "Active").length}
          note={hasDemo ? "Demo records are not counted" : undefined}
        />
        <Metric label="Active rules" value={data?.activeRuleCount ?? 0} />
        <Metric label="Events evaluated" value={data?.telemetryCount ?? 0} />
        <Metric
          label="Threat indicators"
          value={data?.intelCount ?? 0}
          note={data?.blocklistCount ? `and ${data.blocklistCount.toLocaleString()} on blocklists` : undefined}
        />
        <Metric
          label="Alert emails sent"
          value={data?.emailCounts.sent ?? 0}
          note={undelivered > 0 ? `${undelivered} not delivered` : undefined}
        />
      </div>

      <div className="flex flex-col items-start justify-between gap-3 lg:flex-row lg:items-center">
        <div className="flex w-full flex-wrap items-center gap-2 lg:w-auto">
          <input
            type="search"
            aria-label="Search detections"
            className="h-10 w-full rounded-md border bg-background px-3 text-sm md:w-80"
            placeholder="Search attack, rule, device, technique..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as "ALL" | DetectionStatus)}
            className="h-10 rounded-md border bg-background px-3 text-sm"
          >
            <option value="ALL">All statuses</option>
            <option>Active</option>
            <option>Investigating</option>
            <option>Resolved</option>
            <option>False Positive</option>
          </select>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          {hasDemo && user?.role === "admin" && <ActionButton onClick={removeDemo}>Remove demo records</ActionButton>}
          <ActionButton onClick={() => setShowIngest((v) => !v)} aria-expanded={showIngest}>
            {showIngest ? "Hide ingest" : "Ingest telemetry"}
          </ActionButton>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={autoRefresh} onChange={(e) => setAutoRefresh(e.target.checked)} />
            Refresh every 10s
          </label>
        </div>
      </div>

      <Notice notice={loadError ? { tone: "error", text: loadError } : notice} />
      {showIngest && <IngestPanel onIngested={load} />}

      <DetectionsTable
        rows={filtered}
        ai={data?.ai}
        loading={!data && !loadError}
        emptyMessage={
          rows.length > 0
            ? "No detections match your filters."
            : "No detections yet. Ingest telemetry or evaluate Elasticsearch results to get started."
        }
        busyId={busyId}
        onAction={(id, action) => void patchDetection(id, { action })}
        onSendEmail={(id) => void sendAlertEmail(id)}
        onSaveNotes={(id, analystNotes) => void patchDetection(id, { analystNotes })}
        onExplain={(id) => void explain(id)}
      />

      {data && <ThreatPicture {...data.visualization} />}

      <ElasticPanel onIngested={load} />

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Alert email log</CardTitle>
        </CardHeader>
        <CardContent>
          {!data?.emailOutbox.length ? (
            <p className="text-sm text-muted-foreground">No alert emails yet.</p>
          ) : (
            <div className="max-h-60 space-y-2 overflow-auto">
              {data.emailOutbox.map((mail) => (
                <div key={mail.id} className="space-y-1 rounded-md border p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">{mail.subject}</span>
                    <Tag className={mail.status === "sent" ? "text-emerald-400" : "text-amber-300"}>
                      {mail.status === "sent" ? "Sent" : mail.status === "failed" ? "Failed" : "Not delivered (no SMTP)"}
                    </Tag>
                  </div>
                  <div className="text-muted-foreground">
                    To {mail.to} · {new Date(mail.sentAt).toLocaleString()}
                    {mail.error && <span className="block text-red-300">{mail.error}</span>}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
