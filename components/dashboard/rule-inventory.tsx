"use client"

import { useState } from "react"
import { ActionButton, inputClass, Notice, Tag, type NoticeState } from "@/components/dashboard/ui"
import { RuleCardActions } from "@/components/rule-card-actions"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type ClientUser } from "@/lib/client-api"
import { aptIdToName, phaseSlugToTitle } from "@/lib/data"
import type { RuleSource, StoredRule } from "@/lib/types"
import { cn } from "@/lib/utils"

const PAGE_SIZE = 25

const SOURCE_LABELS: Record<RuleSource, string> = {
  builtin: "Built in",
  "github-sigma": "GitHub Sigma",
  manual: "Added by an analyst",
}

export function RuleInventory({
  rules,
  user,
  onChanged,
}: {
  rules: StoredRule[]
  user: ClientUser | null
  onChanged: () => Promise<void>
}) {
  const [search, setSearch] = useState("")
  const [source, setSource] = useState<"ALL" | RuleSource>("ALL")
  const [status, setStatus] = useState<"ALL" | StoredRule["status"]>("ALL")
  const [limit, setLimit] = useState(PAGE_SIZE)
  const [busyId, setBusyId] = useState<string | null>(null)
  const [confirmId, setConfirmId] = useState<string | null>(null)
  const [notice, setNotice] = useState<NoticeState | null>(null)

  const term = search.trim().toLowerCase()
  const filtered = rules.filter(
    (r) =>
      (source === "ALL" || r.source === source) &&
      (status === "ALL" || r.status === status) &&
      [r.title, r.id, r.elkQuery, ...r.mitreTechniques].some((value) => value.toLowerCase().includes(term)),
  )
  const activeCount = rules.filter((r) => r.status === "active").length

  async function run(rule: StoredRule, method: "PATCH" | "DELETE") {
    setBusyId(rule.id)
    setNotice(null)
    const { error } = await api(`/api/rules/${encodeURIComponent(rule.id)}`, {
      method,
      ...(method === "PATCH" ? { body: { status: rule.status === "active" ? "deprecated" : "active" } } : {}),
    })
    if (error) setNotice({ tone: "error", text: error })
    setConfirmId(null)
    await onChanged()
    setBusyId(null)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">
          Rule inventory ({activeCount} active of {rules.length})
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <input
            type="search"
            aria-label="Search rules"
            placeholder="Search title, query or technique"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className={cn(inputClass, "sm:w-72")}
          />
          <select
            aria-label="Filter by source"
            value={source}
            onChange={(e) => setSource(e.target.value as typeof source)}
            className={cn(inputClass, "w-auto")}
          >
            <option value="ALL">All sources</option>
            {Object.entries(SOURCE_LABELS).map(([value, label]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          <select
            aria-label="Filter by state"
            value={status}
            onChange={(e) => setStatus(e.target.value as typeof status)}
            className={cn(inputClass, "w-auto")}
          >
            <option value="ALL">Enabled and disabled</option>
            <option value="active">Enabled</option>
            <option value="deprecated">Disabled</option>
          </select>
        </div>
        <Notice notice={notice} />
        <ul className="max-h-[480px] divide-y divide-border overflow-auto rounded-md border">
          {filtered.length === 0 && <li className="p-4 text-sm text-muted-foreground">No rules match.</li>}
          {filtered.slice(0, limit).map((r) => {
            const canDelete = r.source === "manual" && (user?.role === "admin" || r.author === user?.email)
            return (
              <li key={r.id} className="flex flex-wrap items-start justify-between gap-3 p-3">
                <details className="min-w-0 flex-1 basis-72">
                  <summary className="cursor-pointer text-sm">
                    <span className={r.status === "active" ? "" : "text-muted-foreground line-through"}>{r.title}</span>
                    <span className="mt-1 flex flex-wrap gap-1.5">
                      <Tag>{SOURCE_LABELS[r.source]}</Tag>
                      {r.level && <Tag>{r.level}</Tag>}
                      {r.aptId && <Tag>{aptIdToName[r.aptId]}</Tag>}
                      {r.phaseId && <Tag>{phaseSlugToTitle[r.phaseId]}</Tag>}
                    </span>
                  </summary>
                  <div className="mt-3">
                    <RuleCardActions
                      elkQuery={r.elkQuery}
                      sigmaYaml={r.sigmaYaml}
                      mitreTechniques={r.mitreTechniques}
                      confidenceModifier={r.confidenceModifier}
                    />
                  </div>
                </details>
                <div className="flex gap-1.5">
                  <ActionButton className="h-8" disabled={busyId === r.id} onClick={() => run(r, "PATCH")}>
                    {r.status === "active" ? "Disable" : "Enable"}
                  </ActionButton>
                  {canDelete &&
                    (confirmId === r.id ? (
                      <ActionButton
                        className="h-8 border-destructive/60 text-red-300"
                        disabled={busyId === r.id}
                        onClick={() => run(r, "DELETE")}
                      >
                        Confirm delete
                      </ActionButton>
                    ) : (
                      <ActionButton className="h-8" onClick={() => setConfirmId(r.id)}>
                        Delete
                      </ActionButton>
                    ))}
                </div>
              </li>
            )
          })}
        </ul>
        {filtered.length > limit && (
          <div className="flex items-center justify-center gap-3 text-xs text-muted-foreground">
            Showing {limit} of {filtered.length}
            <ActionButton onClick={() => setLimit((n) => n + PAGE_SIZE)}>Show more</ActionButton>
          </div>
        )}
      </CardContent>
    </Card>
  )
}
