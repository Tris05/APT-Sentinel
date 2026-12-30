"use client"

import { useCallback, useEffect, useState } from "react"
import { ActionButton, Field, inputClass, Notice, Tag, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type ClientUser } from "@/lib/client-api"
import type { PublicCollector } from "@/lib/collectors"

const POLL_MS = 15_000
/** Collectors report at least every five minutes. */
const ONLINE_MS = 6 * 60_000

function CopyBlock({ text }: { text: string }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex items-start gap-2">
      <pre className="min-w-0 flex-1 whitespace-pre-wrap break-all rounded-md border bg-background p-2.5 font-mono text-[11px]">
        {text}
      </pre>
      <ActionButton
        className="h-8"
        onClick={async () => {
          await navigator.clipboard.writeText(text)
          setCopied(true)
        }}
      >
        {copied ? "Copied" : "Copy"}
      </ActionButton>
    </div>
  )
}

function SetupSteps({ name, token, onDone }: { name: string; token: string; onDone: () => void }) {
  const run = `$env:APT_SENTINEL_TOKEN = '${token}'; powershell -ExecutionPolicy Bypass -File .\\apt-sentinel-collector.ps1 -Server ${window.location.origin}`
  return (
    <div className="space-y-3 rounded-md border border-primary/50 p-3 text-xs">
      <p className="font-medium">Set up {name}</p>
      <ol className="list-decimal space-y-3 pl-5">
        <li>
          <a href="/apt-sentinel-collector.ps1" download className="text-primary underline underline-offset-4">
            Download the collector script
          </a>{" "}
          to that computer.
        </li>
        <li className="space-y-2">
          <p>
            Open PowerShell in the folder with the script and run the command below. Open it as administrator to include
            sign-ins and other Security events.
          </p>
          <CopyBlock text={run} />
        </li>
      </ol>
      <p className="text-amber-200">The token is shown only now. If you lose it, add the collector again.</p>
      <ActionButton onClick={onDone}>Done</ActionButton>
    </div>
  )
}

export function CollectorsCard({ user }: { user: ClientUser | null }) {
  const [collectors, setCollectors] = useState<PublicCollector[] | null>(null)
  const [name, setName] = useState("")
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null)
  const [confirmId, setConfirmId] = useState<string | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState(false)
  const isAdmin = user?.role === "admin"

  const load = useCallback(async () => {
    const { data, error } = await api<{ collectors: PublicCollector[] }>("/api/collectors")
    if (data) setCollectors(data.collectors)
    else setNotice({ tone: "error", text: error })
  }, [])

  useEffect(() => {
    void load()
    const id = setInterval(() => {
      if (!document.hidden) void load()
    }, POLL_MS)
    return () => clearInterval(id)
  }, [load])

  async function add() {
    setBusy(true)
    setNotice(null)
    const { data, error } = await api<{ collector: PublicCollector; token: string }>("/api/collectors", {
      method: "POST",
      body: { name },
    })
    if (data) {
      setCreated({ name: data.collector.name, token: data.token })
      setName("")
    } else {
      setNotice({ tone: "error", text: error })
    }
    await load()
    setBusy(false)
  }

  async function remove(id: string) {
    setBusy(true)
    const { error } = await api(`/api/collectors/${id}`, { method: "DELETE" })
    setNotice(error ? { tone: "error", text: error } : null)
    setConfirmId(null)
    await load()
    setBusy(false)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Computers sending logs</CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        {collectors?.length === 0 && (
          <p className="text-sm text-muted-foreground">
            No computer sends its logs yet.{" "}
            {isAdmin ? "Add one to check its Windows events against your rules as they happen." : "An administrator can add one."}
          </p>
        )}
        {collectors && collectors.length > 0 && (
          <ul className="divide-y divide-border rounded-md border">
            {collectors.map((c) => {
              const online = c.lastSeenAt && Date.now() - Date.parse(c.lastSeenAt) < ONLINE_MS
              return (
                <li key={c.id} className="flex flex-wrap items-center justify-between gap-3 px-3 py-2">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-sm">
                      <span className="break-all">{c.name}</span>
                      <Tag className={online ? "border-emerald-500/40 text-emerald-300" : undefined}>
                        {online ? "Connected" : c.lastSeenAt ? "Not connected" : "Waiting for first contact"}
                      </Tag>
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {c.eventCount.toLocaleString()} events
                      {c.lastSeenAt && `, last seen ${new Date(c.lastSeenAt).toLocaleString()}`}
                    </div>
                  </div>
                  {isAdmin &&
                    (confirmId === c.id ? (
                      <ActionButton
                        className="h-8 border-destructive/60 text-red-300"
                        disabled={busy}
                        onClick={() => remove(c.id)}
                      >
                        Confirm removal
                      </ActionButton>
                    ) : (
                      <ActionButton className="h-8" onClick={() => setConfirmId(c.id)}>
                        Remove
                      </ActionButton>
                    ))}
                </li>
              )
            })}
          </ul>
        )}
        <Notice notice={notice} />
        {created ? (
          <SetupSteps {...created} onDone={() => setCreated(null)} />
        ) : (
          isAdmin && (
            <form
              className="flex flex-wrap items-end gap-3"
              onSubmit={(e) => {
                e.preventDefault()
                void add()
              }}
            >
              <Field label="Computer name" className="w-full sm:w-64">
                <input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} required className={inputClass} />
              </Field>
              <ActionButton type="submit" variant="primary" disabled={busy || !name.trim()}>
                Add computer
              </ActionButton>
            </form>
          )
        )}
      </CardContent>
    </Card>
  )
}
