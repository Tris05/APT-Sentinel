"use client"

import { useState } from "react"
import { ActionButton, Field, inputClass, Notice, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api } from "@/lib/client-api"
import type { AutoSyncSettings } from "@/lib/types"
import { cn } from "@/lib/utils"

interface SyncSummary {
  repo: string
  totalFiles: number
  fetchedCount: number
  remaining: number
  addedCount: number
  updatedCount: number
  skipped: Array<{ sourceRef: string; reason: string }>
  errors: string[]
}

function describeSync(s: SyncSummary): NoticeState {
  if (s.fetchedCount === 0) {
    return s.totalFiles === 0
      ? { tone: "warn", text: "That directory has no Sigma rule files." }
      : { tone: "ok", text: `All ${s.totalFiles} rules from ${s.repo} are already up to date.` }
  }
  const parts = [`${s.addedCount} rules added, ${s.updatedCount} updated.`]
  if (s.skipped.length > 0) {
    parts.push(`${s.skipped.length} not supported (${s.skipped[0].sourceRef.split("/").pop()}: ${s.skipped[0].reason})`)
  }
  if (s.errors.length > 0) parts.push(`${s.errors.length} failed to download.`)
  if (s.remaining > 0) parts.push(`${s.remaining} more are available. Sync again to fetch the next batch.`)
  return { tone: s.errors.length > 0 ? "warn" : "ok", text: parts.join(" ") }
}

const INTERVALS: Array<[number, string]> = [
  [60, "Every hour"],
  [360, "Every 6 hours"],
  [1440, "Every day"],
  [10080, "Every week"],
]

export function SyncCard({
  settings,
  lastSyncAt,
  onChanged,
}: {
  settings: AutoSyncSettings
  lastSyncAt?: string
  onChanged: () => Promise<void>
}) {
  const [form, setForm] = useState(settings)
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState<"sync" | "save" | null>(null)
  const update = (patch: Partial<AutoSyncSettings>) => setForm((current) => ({ ...current, ...patch }))

  async function syncNow() {
    setBusy("sync")
    setNotice(null)
    const { data, error } = await api<SyncSummary>("/api/sync/github", {
      method: "POST",
      body: { repo: form.repo, directory: form.directory, limit: form.limit },
    })
    setNotice(data ? describeSync(data) : { tone: "error", text: error })
    await onChanged()
    setBusy(null)
  }

  async function save() {
    setBusy("save")
    setNotice(null)
    const { data, error } = await api<{ autoSync: AutoSyncSettings }>("/api/settings/auto-sync", {
      method: "PUT",
      body: form,
    })
    if (data) {
      setForm(data.autoSync)
      setNotice({
        tone: "ok",
        text: data.autoSync.enabled
          ? "Automatic sync is on. The first run starts within a minute."
          : "Settings saved. Automatic sync is off.",
      })
      await onChanged()
    } else {
      setNotice({ tone: "error", text: error })
    }
    setBusy(null)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Sigma rules from GitHub</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_1fr_90px]">
          <Field label="Repository">
            <input value={form.repo} onChange={(e) => update({ repo: e.target.value })} className={cn(inputClass, "font-mono")} />
          </Field>
          <Field label="Rules directory">
            <input
              value={form.directory}
              onChange={(e) => update({ directory: e.target.value })}
              className={cn(inputClass, "font-mono")}
            />
          </Field>
          <Field label="Per sync">
            <input
              type="number"
              min={1}
              max={100}
              value={form.limit}
              onChange={(e) => update({ limit: Number(e.target.value) })}
              className={inputClass}
            />
          </Field>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <ActionButton variant="primary" onClick={syncNow} disabled={busy !== null}>
            {busy === "sync" ? "Fetching and compiling..." : "Sync now"}
          </ActionButton>
          <span className="text-xs text-muted-foreground">
            {lastSyncAt ? `Last synced ${new Date(lastSyncAt).toLocaleString()}` : "Not synced yet"}
          </span>
        </div>

        <fieldset className="min-w-0 space-y-3 rounded-md border p-3">
          <legend className="px-1 text-xs font-medium">Automatic sync</legend>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={form.enabled} onChange={(e) => update({ enabled: e.target.checked })} />
              Sync automatically
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={form.includeIntel}
                onChange={(e) => update({ includeIntel: e.target.checked })}
              />
              Also pull threat intelligence
            </label>
            <select
              aria-label="How often to sync"
              value={form.intervalMinutes}
              onChange={(e) => update({ intervalMinutes: Number(e.target.value) })}
              className={cn(inputClass, "w-auto")}
            >
              {!INTERVALS.some(([minutes]) => minutes === form.intervalMinutes) && (
                <option value={form.intervalMinutes}>Every {form.intervalMinutes} minutes</option>
              )}
              {INTERVALS.map(([minutes, label]) => (
                <option key={minutes} value={minutes}>
                  {label}
                </option>
              ))}
            </select>
            <ActionButton className="h-8" onClick={save} disabled={busy !== null}>
              {busy === "save" ? "Saving..." : "Save"}
            </ActionButton>
          </div>
          {settings.lastRunAt && (
            <p className="text-[11px] text-muted-foreground">
              Last automatic run: {new Date(settings.lastRunAt).toLocaleString()}
            </p>
          )}
        </fieldset>
        <Notice notice={notice} />
      </CardContent>
    </Card>
  )
}
