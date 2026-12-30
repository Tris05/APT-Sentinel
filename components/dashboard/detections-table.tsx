"use client"

import { Fragment, useState } from "react"
import { ActionButton, Tag } from "@/components/dashboard/ui"
import type { ExplainerStatus } from "@/lib/explainer"
import { cn } from "@/lib/utils"
import type { DetectionRecord, DetectionStatus } from "@/lib/types"

export type DetectionAction = "resolve" | "flag_fp" | "investigate" | "reopen"

const PAGE_SIZE = 50

const STATUS_STYLES: Record<DetectionStatus, string> = {
  Active: "bg-primary text-primary-foreground",
  Investigating: "bg-amber-400 text-black",
  Resolved: "bg-emerald-700 text-white",
  "False Positive": "bg-zinc-600 text-white",
}

function StatusPill({ status }: { status: DetectionStatus }) {
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium",
        STATUS_STYLES[status],
      )}
    >
      {status}
    </span>
  )
}

function ConfidenceBar({ value }: { value: number }) {
  const clamped = Math.max(0, Math.min(100, value))
  return (
    <div className="w-24">
      <div className="h-2 overflow-hidden rounded bg-background">
        <div className="h-full bg-primary" style={{ width: `${clamped}%` }} />
      </div>
      <div className="mt-1 text-[11px] text-muted-foreground">{clamped}%</div>
    </div>
  )
}

function EmailCell({ row, busy, onSend }: { row: DetectionRecord; busy: boolean; onSend: () => void }) {
  if (row.emailSent) return <span className="text-xs font-medium text-emerald-400">Sent</span>
  return (
    <div className="flex flex-col items-start gap-1.5">
      {row.emailStatus === "queued" && (
        <span className="text-xs text-amber-300" title="SMTP is not configured, so this alert was only recorded locally.">
          Not delivered
        </span>
      )}
      {row.emailStatus === "failed" && <span className="text-xs text-red-300">Failed</span>}
      <ActionButton className="h-7 px-2 text-[11px]" disabled={busy} onClick={onSend}>
        {row.emailStatus ? "Try again" : "Send alert"}
      </ActionButton>
    </div>
  )
}

function NotesEditor({
  row,
  busy,
  onSave,
}: {
  row: DetectionRecord
  busy: boolean
  onSave: (notes: string) => void
}) {
  const [notes, setNotes] = useState(row.analystNotes || "")
  const changed = notes.trim() !== (row.analystNotes || "")
  return (
    <div>
      <label className="font-medium" htmlFor={`notes-${row.id}`}>
        Analyst notes
      </label>
      <textarea
        id={`notes-${row.id}`}
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        maxLength={5000}
        placeholder="What did you find?"
        className="mt-1 min-h-[72px] w-full rounded-md border border-input bg-background p-2.5 text-xs"
      />
      <div className="mt-1 flex justify-end">
        <ActionButton className="h-8" disabled={busy || !changed} onClick={() => onSave(notes)}>
          Save notes
        </ActionButton>
      </div>
    </div>
  )
}

const providerNames = { openai: "OpenAI", ollama: "Ollama, on the server" }

function Explanation({ row, ai, onExplain }: { row: DetectionRecord; ai?: ExplainerStatus; onExplain: () => void }) {
  const pending = ai?.pendingIds.includes(row.id)
  const error = ai?.errors[row.id]
  return (
    <div className="space-y-2 rounded-md border bg-background/70 p-3 lg:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="font-medium">AI explanation</h4>
        {ai?.available && (
          <ActionButton className="h-7 px-2 text-[11px]" disabled={pending} onClick={onExplain}>
            {pending ? "Writing..." : row.aiSummary ? "Write again" : "Explain with AI"}
          </ActionButton>
        )}
      </div>
      {row.aiSummary && (
        <>
          <p className="max-w-prose whitespace-pre-line break-words text-sm">{row.aiSummary}</p>
          <p className="text-[11px] text-muted-foreground">Written by {row.aiModel}. Check it against the evidence below.</p>
        </>
      )}
      {!row.aiSummary && !pending && (
        <p className="text-muted-foreground">
          {ai?.available
            ? `Uses ${ai.model} (${providerNames[ai.provider!]}).`
            : "No AI model is available. Start Ollama on the server, or set OPENAI_API_KEY."}
        </p>
      )}
      {error && !pending && <p className="text-red-300">{error}</p>}
    </div>
  )
}

function Evidence({
  row,
  ai,
  busy,
  onExplain,
  onSaveNotes,
}: {
  row: DetectionRecord
  ai?: ExplainerStatus
  busy: boolean
  onExplain: () => void
  onSaveNotes: (notes: string) => void
}) {
  const facts: Array<[string, string | undefined]> = [
    ["Rule", row.ruleTitle ? `${row.ruleTitle} (${row.ruleId})` : row.ruleId],
    ["Detected", new Date(row.createdAt).toLocaleString()],
    ["Last seen", row.lastSeenAt && `${new Date(row.lastSeenAt).toLocaleString()}, ${row.occurrences} times in total`],
    ["Process", row.processName],
    ["Command", row.commandLine],
    ["Source", row.sourceIp],
    ["Destination", row.destinationIp],
    ["Correlated events", row.eventIds && row.eventIds.length > 1 ? String(row.eventIds.length) : undefined],
    ["Rule summary", row.aiSummary ? row.summary : undefined],
    ["Last triaged by", row.resolvedBy],
  ]
  return (
    <div className="grid gap-5 text-xs lg:grid-cols-2">
      <Explanation row={row} ai={ai} onExplain={onExplain} />
      <div className="space-y-4">
        <dl className="grid grid-cols-[110px_1fr] gap-x-3 gap-y-1">
          {facts.map(([label, value]) =>
            value ? (
              <Fragment key={label}>
                <dt className="text-muted-foreground">{label}</dt>
                <dd className="break-words [overflow-wrap:anywhere]">{value}</dd>
              </Fragment>
            ) : null,
          )}
        </dl>
        {row.matchedClauses.length > 0 && (
          <div>
            <h4 className="font-medium">Matched clauses</h4>
            <ul className="mt-1 list-disc space-y-0.5 pl-5 font-mono text-[11px]">
              {row.matchedClauses.map((clause, i) => (
                <li key={i} className="break-all">
                  {clause}
                </li>
              ))}
            </ul>
          </div>
        )}
        <NotesEditor key={row.analystNotes || ""} row={row} busy={busy} onSave={onSaveNotes} />
      </div>
      <div>
        <h4 className="font-medium">Retrieved context</h4>
        <ul className="mt-1 space-y-1.5">
          {row.ragCitations.map((citation, i) => (
            <li key={i} className="rounded border bg-background/70 px-2.5 py-1.5">
              <span className="font-semibold">{citation.label}</span>
              <span className="mt-0.5 block break-words text-muted-foreground">{citation.excerpt}</span>
            </li>
          ))}
        </ul>
      </div>
    </div>
  )
}

export function DetectionsTable({
  rows,
  ai,
  loading,
  emptyMessage,
  busyId,
  onAction,
  onSendEmail,
  onSaveNotes,
  onExplain,
}: {
  rows: DetectionRecord[]
  ai?: ExplainerStatus
  loading: boolean
  emptyMessage: string
  busyId: string | null
  onAction: (id: string, action: DetectionAction) => void
  onSendEmail: (id: string) => void
  onSaveNotes: (id: string, notes: string) => void
  onExplain: (id: string) => void
}) {
  const [expandedId, setExpandedId] = useState<string | null>(null)
  const [limit, setLimit] = useState(PAGE_SIZE)
  const message = loading ? "Loading detections..." : rows.length === 0 ? emptyMessage : null

  return (
    <div>
      <div className="overflow-auto rounded-lg border">
        <table className="w-full text-sm">
          <thead className="bg-muted/40 text-left">
            <tr className="border-b">
              {["Attack / rule", "Phase", "Device", "Confidence", "Summary", "Status", "Email", "Actions"].map((h) => (
                <th key={h} className="px-3 py-2">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {message && (
              <tr>
                <td className="px-3 py-6 text-muted-foreground" colSpan={8}>
                  {message}
                </td>
              </tr>
            )}
            {rows.slice(0, limit).map((r) => {
              const busy = busyId === r.id
              const expanded = expandedId === r.id
              const closed = r.status === "Resolved" || r.status === "False Positive"
              return (
                <Fragment key={r.id}>
                  <tr className="border-b align-top">
                    <td className="min-w-44 px-3 py-2.5">
                      <div className="font-medium">{r.attackName}</div>
                      {r.ruleTitle && r.ruleTitle !== r.attackName && (
                        <div className="text-xs text-muted-foreground">{r.ruleTitle}</div>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <span className="font-mono text-[11px] text-muted-foreground">{r.id}</span>
                        {r.dataOrigin === "demo" && (
                          <Tag className="border-amber-500/40 uppercase text-amber-300">Demo</Tag>
                        )}
                        {(r.occurrences ?? 1) > 1 && <Tag>Seen {r.occurrences} times</Tag>}
                        {r.mitreTechniques?.map((t) => (
                          <Tag key={t} className="font-mono">
                            {t}
                          </Tag>
                        ))}
                      </div>
                    </td>
                    <td className="px-3 py-2.5">{r.phase}</td>
                    <td className="px-3 py-2.5 font-mono text-[12px]">{r.deviceId}</td>
                    <td className="px-3 py-2.5">
                      <ConfidenceBar value={r.confidence} />
                    </td>
                    <td className="min-w-72 max-w-md px-3 py-2.5">
                      <p className="line-clamp-4 break-words">{r.aiSummary ?? r.summary}</p>
                      <button
                        type="button"
                        aria-expanded={expanded}
                        onClick={() => setExpandedId(expanded ? null : r.id)}
                        className="mt-1 text-[11px] text-primary hover:text-foreground"
                      >
                        {expanded ? "Hide evidence" : `Show evidence and notes${r.analystNotes ? " (1 note)" : ""}`}
                      </button>
                    </td>
                    <td className="px-3 py-2.5">
                      <StatusPill status={r.status} />
                    </td>
                    <td className="px-3 py-2.5">
                      <EmailCell row={r} busy={busy} onSend={() => onSendEmail(r.id)} />
                    </td>
                    <td className="px-3 py-2.5">
                      <div className="flex flex-wrap gap-1.5">
                        {closed ? (
                          <ActionButton className="h-8" disabled={busy} onClick={() => onAction(r.id, "reopen")}>
                            Reopen
                          </ActionButton>
                        ) : (
                          <>
                            <ActionButton
                              variant="primary"
                              className="h-8"
                              disabled={busy}
                              onClick={() => onAction(r.id, "resolve")}
                            >
                              Resolve
                            </ActionButton>
                            {r.status === "Active" && (
                              <ActionButton className="h-8" disabled={busy} onClick={() => onAction(r.id, "investigate")}>
                                Investigate
                              </ActionButton>
                            )}
                            <ActionButton className="h-8" disabled={busy} onClick={() => onAction(r.id, "flag_fp")}>
                              False positive
                            </ActionButton>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                  {expanded && (
                    <tr className="border-b bg-muted/20">
                      <td colSpan={8} className="p-4">
                        <Evidence
                          row={r}
                          ai={ai}
                          busy={busy}
                          onExplain={() => onExplain(r.id)}
                          onSaveNotes={(notes) => onSaveNotes(r.id, notes)}
                        />
                      </td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>
      {rows.length > limit && (
        <div className="mt-3 flex items-center justify-center gap-3 text-xs text-muted-foreground">
          Showing {limit} of {rows.length}
          <ActionButton onClick={() => setLimit((n) => n + PAGE_SIZE)}>Show more</ActionButton>
        </div>
      )}
    </div>
  )
}
