"use client"

import type { PictureBucket } from "@/lib/picture"
import type { ReactNode } from "react"

function EmptyState({ children }: { children: string }) {
  return (
    <div className="flex min-h-36 items-center justify-center rounded-md border border-dashed border-border px-5 text-center text-sm text-muted-foreground">
      {children}
    </div>
  )
}

function RankedBars({
  rows,
  empty,
}: {
  rows: PictureBucket[]
  empty: string
}) {
  if (!rows.length) return <EmptyState>{empty}</EmptyState>
  const max = Math.max(...rows.map((row) => row.count), 1)
  return (
    <div className="mt-5 space-y-4" role="list">
      {rows.slice(0, 8).map((row) => (
        <div key={row.label} role="listitem" className="grid grid-cols-[minmax(105px,1fr)_minmax(80px,2fr)_32px] items-center gap-3 text-xs">
          <span className="truncate text-muted-foreground" title={row.label}>{row.label}</span>
          <div
            className="h-2 overflow-hidden rounded-sm bg-secondary"
            role="meter"
            aria-label={`${row.label}: ${row.count} detections`}
            aria-valuemin={0}
            aria-valuemax={max}
            aria-valuenow={row.count}
          >
            <div className="chart-reveal h-full rounded-sm bg-primary" style={{ width: `${Math.max(4, (row.count / max) * 100)}%` }} />
          </div>
          <span className="text-right font-mono tabular-nums text-foreground">{row.count}</span>
        </div>
      ))}
      <p className="pt-1 text-[11px] text-muted-foreground">Detection count · top {Math.min(rows.length, 8)} groups</p>
    </div>
  )
}

function Timeline({ rows }: { rows: PictureBucket[] }) {
  if (!rows.length) return <EmptyState>No dated detections are available yet.</EmptyState>
  const visible = rows.slice(-14)
  const max = Math.max(...visible.map((row) => row.count), 1)
  return (
    <div className="mt-4">
      <div className="mb-2 flex items-center justify-between text-[11px] text-muted-foreground">
        <span>Daily detections</span><span>Most recent {visible.length} days with activity</span>
      </div>
      <div className="max-h-60 space-y-2 overflow-y-auto pr-1">
        {visible.map((row) => (
          <div key={row.label} className="grid grid-cols-[92px_1fr_32px] items-center gap-3 text-xs">
            <time dateTime={row.label} className="font-mono text-muted-foreground">{row.label}</time>
            <div className="h-2 rounded-sm bg-secondary" role="meter" aria-label={`${row.label}: ${row.count} detections`} aria-valuemin={0} aria-valuemax={max} aria-valuenow={row.count}>
              <div className="h-full rounded-sm bg-primary" style={{ width: `${Math.max(4, (row.count / max) * 100)}%` }} />
            </div>
            <span className="text-right font-mono tabular-nums">{row.count}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

function SummaryList({ rows, empty }: { rows: PictureBucket[]; empty: string }) {
  if (!rows.length) return <EmptyState>{empty}</EmptyState>
  return (
    <ul className="mt-4 divide-y divide-border">
      {rows.map((row) => (
        <li key={row.label} className="flex items-center justify-between gap-4 py-3 text-sm">
          <span className="text-muted-foreground">{row.label}</span>
          <span className="font-mono tabular-nums">{row.count}</span>
        </li>
      ))}
    </ul>
  )
}

function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <article className="lift rounded-lg border bg-card p-5">
      <h4 className="text-sm font-medium">{title}</h4>
      {children}
    </article>
  )
}

export function ThreatPicture({
  byAttack = [],
  byPhase = [],
  byDay = [],
  byConfidence = [],
  byStatus = [],
}: {
  byAttack?: PictureBucket[]
  byPhase?: PictureBucket[]
  byDay?: PictureBucket[]
  byConfidence?: PictureBucket[]
  byStatus?: PictureBucket[]
}) {
  const total = byStatus.reduce((sum, row) => sum + row.count, 0)
  return (
    <section className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h3 className="text-lg">Detection overview</h3>
          <p className="mt-1 text-sm text-muted-foreground">Attack attribution, lifecycle coverage, and daily alert volume from recorded detections.</p>
        </div>
        <div className="rounded-md border border-border bg-card px-3 py-2 text-right">
          <div className="font-mono text-xl tabular-nums">{total}</div>
          <div className="text-[10px] uppercase tracking-wider text-muted-foreground">Total detections</div>
        </div>
      </div>
      {total === 0 ? (
        <EmptyState>Detection visualizations will populate when telemetry produces recorded alerts.</EmptyState>
      ) : (
        <div className="grid gap-4 lg:grid-cols-2 animate-rise">
          <Panel title="Detections by attack group">
            <RankedBars rows={byAttack} empty="Attack groups will appear when alerts include attribution." />
          </Panel>
          <Panel title="Detections across lifecycle stages">
            <RankedBars rows={byPhase} empty="Lifecycle stages will appear when alerts include phase attribution." />
          </Panel>
          <Panel title="Alert volume over time"><Timeline rows={byDay} /></Panel>
          <Panel title="Triage status">
            <SummaryList rows={byStatus} empty="No triage statuses are recorded yet." />
          </Panel>
          <Panel title="Confidence distribution">
            <RankedBars rows={byConfidence} empty="Confidence scores will appear with recorded alerts." />
          </Panel>
        </div>
      )}
    </section>
  )
}
