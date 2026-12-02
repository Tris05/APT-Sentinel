"use client"

import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"
import { ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart"
import type { PictureBucket } from "@/lib/picture"

const chartConfig = {
  count: { label: "Detections", color: "var(--chart-1)" },
}

function EmptyPicture({ label }: { label: string }) {
  return (
    <div className="flex h-48 items-center justify-center rounded-md border border-dashed border-border px-4 text-center text-sm text-muted-foreground">
      {label}
    </div>
  )
}

function Bars({
  data,
  layout,
}: {
  data: PictureBucket[]
  layout: "horizontal" | "vertical"
}) {
  if (data.length === 0) return null
  const vertical = layout === "vertical"
  return (
    <ChartContainer config={chartConfig} className="aspect-auto h-56 w-full">
      <BarChart
        data={data}
        layout={vertical ? "vertical" : "horizontal"}
        margin={{ left: 4, right: 8, top: 8, bottom: 0 }}
      >
        <CartesianGrid vertical={!vertical} horizontal={vertical} stroke="var(--border)" />
        {vertical ? (
          <>
            <XAxis type="number" allowDecimals={false} tickLine={false} axisLine={false} />
            <YAxis
              type="category"
              dataKey="label"
              width={128}
              tickLine={false}
              axisLine={false}
            />
          </>
        ) : (
          <XAxis dataKey="label" tickLine={false} axisLine={false} />
        )}
        <ChartTooltip content={<ChartTooltipContent />} />
        <Bar dataKey="count" fill="var(--color-count)" radius={2} maxBarSize={28} />
      </BarChart>
    </ChartContainer>
  )
}

export function ThreatPicture({
  byPhase,
  byDay,
  byConfidence,
  byStatus,
}: {
  byPhase?: PictureBucket[]
  byDay?: PictureBucket[]
  byConfidence?: PictureBucket[]
  byStatus?: PictureBucket[]
}) {
  byPhase ??= []
  byDay ??= []
  byConfidence ??= []
  byStatus ??= []
  const hasRows = byPhase.length + byDay.length + byConfidence.length + byStatus.length > 0
  return (
    <section className="space-y-4">
      <div>
        <h3 className="text-lg">Detection picture</h3>
        <p className="mt-1 text-sm text-muted-foreground">
          Counts taken from detections stored on this deployment.
        </p>
      </div>
      {!hasRows ? (
        <EmptyPicture label="No detections are stored yet. Ingest telemetry to draw this picture." />
      ) : (
        <div className="grid gap-4 lg:grid-cols-2 animate-rise">
          <article className="lift rounded-lg border bg-card p-4">
            <h4 className="text-sm font-medium">Detections by phase</h4>
            {byPhase.length === 0 ? (
              <EmptyPicture label="No phase is recorded on the stored detections." />
            ) : (
              <Bars data={byPhase} layout="vertical" />
            )}
          </article>
          <article className="lift rounded-lg border bg-card p-4">
            <h4 className="text-sm font-medium">Detections by day</h4>
            {byDay.length === 0 ? (
              <EmptyPicture label="Stored detections have no timestamps." />
            ) : (
              <Bars data={byDay} layout="horizontal" />
            )}
          </article>
          <article className="lift rounded-lg border bg-card p-4">
            <h4 className="text-sm font-medium">Confidence bands</h4>
            {byConfidence.length === 0 ? (
              <EmptyPicture label="No confidence scores are stored." />
            ) : (
              <Bars data={byConfidence} layout="horizontal" />
            )}
          </article>
          <article className="lift rounded-lg border bg-card p-4">
            <h4 className="text-sm font-medium">Triage status</h4>
            <ul className="mt-4 space-y-3">
              {byStatus.map((row) => (
                <li key={row.label} className="flex items-center justify-between gap-4 text-sm">
                  <span>{row.label}</span>
                  <span className="font-mono tabular-nums text-foreground">{row.count}</span>
                </li>
              ))}
            </ul>
          </article>
        </div>
      )}
    </section>
  )
}
