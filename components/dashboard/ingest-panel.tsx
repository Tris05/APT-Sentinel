"use client"

import { useState } from "react"
import { ActionButton, Notice, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api } from "@/lib/client-api"
import type { IngestResult } from "@/lib/ingest"

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`

export function describeIngest(result: IngestResult): NoticeState {
  const parts = [
    `Evaluated ${plural(result.evaluatedEvents, "event")} against ${plural(result.rulesChecked, "active rule")}: ${plural(result.detectionsTriggered, "detection")}.`,
  ]
  if (result.repeatedDetections > 0) {
    parts.push(`${plural(result.repeatedDetections, "repeat")} added to existing detections.`)
  }
  if (result.emailsSent > 0) parts.push(`${plural(result.emailsSent, "alert email")} sent.`)
  if (result.emailsQueued > 0) {
    parts.push(`${plural(result.emailsQueued, "alert email")} kept in the local outbox, because SMTP is not configured.`)
  }
  if (result.emailsFailed > 0) parts.push(`${plural(result.emailsFailed, "alert email")} could not be delivered.`)
  if (result.duplicateEvents > 0) parts.push(`${plural(result.duplicateEvents, "event")} skipped as already evaluated.`)
  if (result.rejected.length > 0) {
    parts.push(
      `${plural(result.rejected.length, "event")} could not be read: ${result.rejected
        .slice(0, 3)
        .map((r) => `event ${r.index + 1} ${r.error}`)
        .join("; ")}.`,
    )
  }
  return { tone: result.rejected.length > 0 || result.emailsFailed > 0 ? "warn" : "ok", text: parts.join(" ") }
}

/** A phishing chain: a macro document arrives, then Word starts an encoded PowerShell command. */
function exampleEvents() {
  const at = (minutesAgo: number) => new Date(Date.now() - minutesAgo * 60_000).toISOString()
  return [
    {
      category: "email",
      deviceId: "EXAMPLE-MAIL",
      timestamp: at(6),
      userId: "j.doe",
      attachmentName: "invoice.docm",
      macroEnabled: true,
    },
    {
      category: "process",
      deviceId: "EXAMPLE-WS01",
      timestamp: at(2),
      userId: "j.doe",
      eventCode: 1,
      processName: "powershell.exe",
      parentProcessName: "WINWORD.EXE",
      commandLine: "powershell.exe -NoP -EncodedCommand SQBFAFgA",
    },
  ]
}

export function IngestPanel({ onIngested }: { onIngested: () => Promise<void> }) {
  const [text, setText] = useState("")
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit() {
    setNotice(null)
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    } catch (err) {
      setNotice({ tone: "error", text: `This is not valid JSON: ${err instanceof Error ? err.message : String(err)}` })
      return
    }
    setBusy(true)
    const { data, error } = await api<IngestResult>("/api/telemetry/ingest", {
      method: "POST",
      body: { events: Array.isArray(parsed) ? parsed : [parsed] },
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
        <CardTitle className="text-base">Ingest telemetry</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Paste one event or a JSON array. Elastic (ECS or Winlogbeat) documents, raw Sysmon records and APT
          Sentinel&apos;s own format all work. Each event is checked against every active rule and threat indicator.
        </p>
        <textarea
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder='{"category": "process", "deviceId": "HOSTNAME", "eventCode": 1, "processName": "..."}'
          aria-label="Telemetry event JSON"
          spellCheck={false}
          className="min-h-[180px] w-full rounded-md border border-input bg-background p-3 font-mono text-xs"
        />
        <Notice notice={notice} />
        <div className="flex flex-wrap justify-end gap-2">
          <ActionButton onClick={() => setText(JSON.stringify(exampleEvents(), null, 2))}>Fill in an example</ActionButton>
          <ActionButton variant="primary" onClick={submit} disabled={busy || !text.trim()}>
            {busy ? "Evaluating..." : "Evaluate telemetry"}
          </ActionButton>
        </div>
      </CardContent>
    </Card>
  )
}
