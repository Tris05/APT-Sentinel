"use client"

import { useCallback, useEffect, useState } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { RuleInventory } from "@/components/dashboard/rule-inventory"
import { SyncCard } from "@/components/dashboard/sync-card"
import { Notice, type NoticeState } from "@/components/dashboard/ui"
import { api, type ClientUser } from "@/lib/client-api"
import { aptIdToName, phases } from "@/lib/data"
import type { AutoSyncSettings, FeedbackEntry, IntelIndicator, StoredRule, SyncLogEntry } from "@/lib/types"

interface RulesState {
  rules: StoredRule[]
  syncLogs: SyncLogEntry[]
  intelIndicators: IntelIndicator[]
  feedback: FeedbackEntry[]
  lastGithubSyncAt?: string
  lastIntelPullAt?: string
  autoSync: AutoSyncSettings
}

export function AutoRuleUpdateTab({ user }: { user: ClientUser | null }) {
  const [state, setState] = useState<RulesState | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const rules = state?.rules ?? []
  const syncLog = state?.syncLogs ?? []
  const intel = state?.intelIndicators ?? []
  const feedbackList = state?.feedback ?? []

  // Intel pull state
  const [pullingIntel, setPullingIntel] = useState(false)
  const [intelNotice, setIntelNotice] = useState<NoticeState | null>(null)

  // Manual rule state
  const [ruleTitle, setRuleTitle] = useState("")
  const [selectedApt, setSelectedApt] = useState("")
  const [selectedPhase, setSelectedPhase] = useState("")
  const [selectedLevel, setSelectedLevel] = useState("")
  const [ruleInputType, setRuleInputType] = useState<"elk" | "sigma">("elk")
  const [manualRule, setManualRule] = useState("")
  const [manualSigmaRule, setManualSigmaRule] = useState("")
  const [ruleNotice, setRuleNotice] = useState<NoticeState | null>(null)
  const [submittingRule, setSubmittingRule] = useState(false)

  // Bidirectional Sigma <-> ELK converter
  const [sigmaRule, setSigmaRule] = useState("")
  const [elkQuery, setElkQuery] = useState("")
  const [converterNotice, setConverterNotice] = useState<NoticeState | null>(null)
  const [converting, setConverting] = useState(false)

  // Feedback state
  const [feedback, setFeedback] = useState("")
  const [verdict, setVerdict] = useState<"approve" | "tune" | "discard">("approve")
  const [feedbackTargetRuleId, setFeedbackTargetRuleId] = useState("")
  const [feedbackNotice, setFeedbackNotice] = useState<NoticeState | null>(null)
  const [submittingFeedback, setSubmittingFeedback] = useState(false)

  const loadState = useCallback(async () => {
    const { data, error } = await api<RulesState>("/api/rules")
    if (data) setState(data)
    setLoadError(error ?? null)
  }, [])

  useEffect(() => {
    void loadState()
  }, [loadState])

  async function pullIntel() {
    setPullingIntel(true)
    setIntelNotice(null)
    const { data, error } = await api<{
      sourcesSucceeded: string[]
      errors: string[]
      totalRetrieved: number
      addedCount: number
    }>("/api/intel/pull", { method: "POST" })
    if (!data) {
      setIntelNotice({ tone: "error", text: error })
    } else {
      const summary = `Pulled ${data.totalRetrieved} indicators from ${data.sourcesSucceeded.join(" and ")} (${data.addedCount} new).`
      setIntelNotice(
        data.errors.length > 0
          ? { tone: "warn", text: `${summary} Not available: ${data.errors.join("; ")}` }
          : { tone: "ok", text: summary },
      )
    }
    await loadState()
    setPullingIntel(false)
  }

  async function runConversion(
    direction: "sigma-to-elk" | "elk-to-sigma",
    inputText: string,
    notify: (notice: NoticeState | null) => void,
  ) {
    setConverting(true)
    notify(null)
    const { data, error } = await api<{ output: string; warnings: string[] }>("/api/rules/convert", {
      method: "POST",
      body: {
        direction,
        input: inputText,
        title: ruleTitle || undefined,
        aptId: selectedApt || undefined,
        phaseId: selectedPhase || undefined,
      },
    })
    if (!data) notify({ tone: "error", text: error })
    else if (data.warnings.length > 0) notify({ tone: "warn", text: data.warnings.join(" ") })
    setConverting(false)
    return data?.output ?? null
  }

  async function convertWorkbench(direction: "sigma-to-elk" | "elk-to-sigma") {
    const input = direction === "sigma-to-elk" ? sigmaRule : elkQuery
    const out = await runConversion(direction, input, setConverterNotice)
    if (out !== null) {
      if (direction === "sigma-to-elk") setElkQuery(out)
      else setSigmaRule(out)
    }
  }

  async function convertManualRule() {
    if (ruleInputType === "sigma") {
      const out = await runConversion("sigma-to-elk", manualSigmaRule, setRuleNotice)
      if (out !== null) {
        setManualRule(out)
        setRuleInputType("elk")
      }
    } else {
      const out = await runConversion("elk-to-sigma", manualRule, setRuleNotice)
      if (out !== null) {
        setManualSigmaRule(out)
        setRuleInputType("sigma")
      }
    }
  }

  async function handleSubmit() {
    setSubmittingRule(true)
    setRuleNotice(null)
    const { data, error } = await api<{ rule: StoredRule; warnings: string[] }>("/api/rules", {
      method: "POST",
      body: {
        title: ruleTitle.trim() || undefined,
        format: ruleInputType,
        query: ruleInputType === "elk" ? manualRule : manualSigmaRule,
        aptId: selectedApt || undefined,
        phaseId: selectedPhase || undefined,
        level: selectedLevel || undefined,
      },
    })
    if (!data) {
      setRuleNotice({ tone: "error", text: error })
    } else {
      const added = `"${data.rule.title}" is now active.`
      setRuleNotice(
        data.warnings.length > 0
          ? { tone: "warn", text: `${added} ${data.warnings.join(" ")}` }
          : { tone: "ok", text: added },
      )
      setRuleTitle("")
      setManualRule("")
      setManualSigmaRule("")
      setSelectedApt("")
      setSelectedPhase("")
      setSelectedLevel("")
      await loadState()
    }
    setSubmittingRule(false)
  }

  async function handleFeedbackSubmit() {
    setSubmittingFeedback(true)
    setFeedbackNotice(null)
    const { data, error } = await api<{ ruleAdjusted?: string }>("/api/feedback", {
      method: "POST",
      body: {
        verdict,
        targetType: feedbackTargetRuleId ? "rule" : "general",
        targetId: feedbackTargetRuleId || undefined,
        comment: feedback,
      },
    })
    if (data) {
      setFeedback("")
      setFeedbackNotice({
        tone: "ok",
        text: data.ruleAdjusted ? `Feedback saved and "${data.ruleAdjusted}" updated.` : "Feedback saved.",
      })
      await loadState()
    } else {
      setFeedbackNotice({ tone: "error", text: error })
    }
    setSubmittingFeedback(false)
  }

  return (
    <div className="space-y-6">
      {/* Live GitHub Sync & Live Threat Intel Pull */}
      <Notice notice={loadError ? { tone: "error", text: loadError } : null} />
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        {state && <SyncCard settings={state.autoSync} lastSyncAt={state.lastGithubSyncAt} onChanged={loadState} />}

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Threat intelligence (CISA KEV, Feodo Tracker, OTX)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <button
              type="button"
              onClick={pullIntel}
              disabled={pullingIntel}
              className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
            >
              {pullingIntel ? "Pulling feeds..." : "Pull latest indicators"}
            </button>
            <span className="ml-3 text-xs text-muted-foreground">
              {state?.lastIntelPullAt
                ? `Last pulled ${new Date(state.lastIntelPullAt).toLocaleString()}`
                : "Not pulled yet"}
            </span>
            <Notice notice={intelNotice} />
            <div className="max-h-56 overflow-auto space-y-2 text-xs">
              {intel.length === 0 ? (
                <p className="text-muted-foreground">Indicators you pull are matched against every event you ingest.</p>
              ) : (
                intel.slice(0, 100).map((item) => (
                  <div key={item.id} className="rounded border p-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold">{item.value}</span>
                      <span className="rounded bg-secondary px-1.5 py-0.5 text-[10px]">
                        {item.source} · {item.severity}
                      </span>
                    </div>
                    <div className="text-muted-foreground mt-0.5">
                      {item.title}
                      {item.relatedApts.length > 0 && ` · ${item.relatedApts.map((id) => aptIdToName[id]).join(", ")}`}
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Bidirectional Sigma <-> ELK Compiler Workbench */}
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Convert between Sigma and Elastic</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label className="text-sm font-medium" htmlFor="sigma-input">Sigma YAML</label>
                <textarea
                  id="sigma-input"
                  value={sigmaRule}
                  onChange={(e) => setSigmaRule(e.target.value)}
                  className="mt-1 w-full min-h-[210px] rounded-md border border-input bg-background p-3 text-xs font-mono"
                  placeholder="Paste Sigma YAML rule..."
                />
              </div>
              <div>
                <label className="text-sm font-medium" htmlFor="elk-input">Elastic query</label>
                <textarea
                  id="elk-input"
                  value={elkQuery}
                  onChange={(e) => setElkQuery(e.target.value)}
                  className="mt-1 w-full min-h-[210px] rounded-md border border-input bg-background p-3 text-xs font-mono"
                  placeholder="Paste an Elastic query, or compile one from Sigma..."
                />
              </div>
            </div>
            <Notice notice={converterNotice} />
            <div className="flex flex-wrap justify-between gap-2">
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={converting || !sigmaRule.trim()}
                  onClick={() => convertWorkbench("sigma-to-elk")}
                  className="inline-flex h-9 items-center rounded-md bg-primary px-3 text-xs text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
                >
                  Sigma to Elastic
                </button>
                <button
                  type="button"
                  disabled={converting || !elkQuery.trim()}
                  onClick={() => convertWorkbench("elk-to-sigma")}
                  className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
                >
                  Elastic to Sigma
                </button>
              </div>
              <button
                type="button"
                disabled={!elkQuery.trim() && !sigmaRule.trim()}
                onClick={() => {
                  if (elkQuery.trim()) {
                    setManualRule(elkQuery)
                    setRuleInputType("elk")
                  } else if (sigmaRule) {
                    setManualSigmaRule(sigmaRule)
                    setRuleInputType("sigma")
                  }
                }}
                className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
              >
                Use in the form below
              </button>
            </div>
          </CardContent>
        </Card>

      {/* Manual Rule Addition & Syntax Validation */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Add a rule</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
            <div>
              <label className="text-sm font-medium" htmlFor="rule-title">Rule title</label>
              <input
                id="rule-title"
                type="text"
                value={ruleTitle}
                onChange={(e) => setRuleTitle(e.target.value)}
                placeholder="e.g. Custom Certutil Decode Hunt"
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              />
            </div>
            <div>
              <label className="text-sm font-medium" htmlFor="rule-apt">APT group</label>
              <select
                id="rule-apt"
                value={selectedApt}
                onChange={(e) => setSelectedApt(e.target.value)}
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">Not specific to a group</option>
                {Object.entries(aptIdToName).map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="text-sm font-medium" htmlFor="rule-phase">Lifecycle phase</label>
              <select
                id="rule-phase"
                value={selectedPhase}
                onChange={(e) => setSelectedPhase(e.target.value)}
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">Not assigned</option>
                {phases.map((phase) => (
                  <option key={phase.id} value={phase.id}>
                    {phase.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="text-sm font-medium" htmlFor="rule-level">Severity</label>
              <select
                id="rule-level"
                value={selectedLevel || (ruleInputType === "elk" ? "medium" : "")}
                onChange={(e) => setSelectedLevel(e.target.value)}
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              >
                {ruleInputType === "sigma" && <option value="">From the Sigma rule</option>}
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </select>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-2">
              <label className="text-sm font-medium" htmlFor="rule-query">
                Rule query
              </label>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setRuleInputType("elk")}
                  className={`px-3 py-1 text-xs rounded-md border ${
                    ruleInputType === "elk"
                      ? "bg-primary text-primary-foreground border-primary"
                      : "bg-background text-foreground border-input hover:bg-accent"
                  }`}
                >
                  Elastic
                </button>
                <button
                  type="button"
                  onClick={() => setRuleInputType("sigma")}
                  className={`px-3 py-1 text-xs rounded-md border ${
                    ruleInputType === "sigma"
                      ? "bg-primary text-primary-foreground border-primary"
                      : "bg-background text-foreground border-input hover:bg-accent"
                  }`}
                >
                  Sigma
                </button>
              </div>
            </div>

            {ruleInputType === "elk" ? (
              <textarea
                id="rule-query"
                value={manualRule}
                onChange={(e) => setManualRule(e.target.value)}
                placeholder='process where process.name == "certutil.exe" and process.command_line : "*-decode*"'
                className="mt-1 w-full min-h-[120px] rounded-md border border-input bg-background p-3 text-sm font-mono"
              />
            ) : (
              <textarea
                id="rule-query"
                value={manualSigmaRule}
                onChange={(e) => setManualSigmaRule(e.target.value)}
                placeholder="Paste valid Sigma YAML here..."
                className="mt-1 w-full min-h-[120px] rounded-md border border-input bg-background p-3 text-sm font-mono"
              />
            )}
          </div>

          <Notice notice={ruleNotice} />

          <div className="flex justify-between items-center">
            <button
              type="button"
              onClick={convertManualRule}
              disabled={converting || !(ruleInputType === "elk" ? manualRule.trim() : manualSigmaRule.trim())}
              className="inline-flex h-9 items-center rounded-md border border-input px-3 text-xs hover:bg-accent disabled:opacity-50"
            >
              Convert to {ruleInputType === "elk" ? "Sigma" : "Elastic"}
            </button>

            <button
              type="button"
              onClick={handleSubmit}
              disabled={submittingRule || !(ruleInputType === "elk" ? manualRule.trim() : manualSigmaRule.trim())}
              className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-xs text-primary-foreground disabled:opacity-50"
            >
              {submittingRule ? "Validating..." : "Validate and activate"}
            </button>
          </div>
        </CardContent>
      </Card>

      {state && <RuleInventory rules={rules} user={user} onChanged={loadState} />}

      {/* Persisted Audit Log & Analyst Feedback */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Activity log</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="max-h-72 overflow-auto space-y-2 text-xs">
              {syncLog.length === 0 ? (
                <p className="text-muted-foreground">No activity logged yet.</p>
              ) : (
                syncLog.map((entry) => (
                  <div key={entry.id} className="rounded border p-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="uppercase font-mono">{entry.category}</span>
                      <span>{new Date(entry.timestamp).toLocaleString()}</span>
                    </div>
                    <div
                      className={`mt-1 break-words ${entry.status === "error" ? "text-red-300" : entry.status === "warning" ? "text-amber-200" : ""}`}
                    >
                      {entry.message}
                    </div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Feedback and rule tuning</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-medium" htmlFor="fb-verdict">Verdict</label>
                <select
                  id="fb-verdict"
                  value={verdict}
                  onChange={(e) => setVerdict(e.target.value as "approve" | "tune" | "discard")}
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                >
                  <option value="approve">Approve: enable, +3 confidence</option>
                  <option value="tune">Tune down: -3 confidence</option>
                  <option value="discard">Discard: disable the rule</option>
                </select>
              </div>
              <div>
                <label className="text-xs font-medium" htmlFor="fb-rule">Rule (optional)</label>
                <select
                  id="fb-rule"
                  value={feedbackTargetRuleId}
                  onChange={(e) => setFeedbackTargetRuleId(e.target.value)}
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                >
                  <option value="">General feedback</option>
                  {rules.map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.title}{r.status === "active" ? "" : " (disabled)"}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <textarea
              aria-label="Feedback"
              className="w-full min-h-[96px] rounded-md border border-input bg-background p-3 text-sm"
              value={feedback}
              onChange={(e) => setFeedback(e.target.value)}
              placeholder="Summarize feedback on synced rules, false positives, or threat indicators..."
            />

            <Notice notice={feedbackNotice} />

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleFeedbackSubmit}
                disabled={submittingFeedback || !feedback.trim()}
                className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-xs text-primary-foreground disabled:opacity-50"
              >
                {submittingFeedback ? "Saving..." : "Submit feedback"}
              </button>
            </div>

            {feedbackList.length > 0 && (
              <div className="pt-2 border-t space-y-1.5 max-h-32 overflow-auto text-xs">
                {feedbackList.slice(0, 5).map((f) => (
                  <div key={f.id} className="text-muted-foreground">
                    <span className="font-semibold uppercase text-foreground">[{f.verdict}]</span>{" "}
                    {f.comment} <span className="opacity-75">({f.analystEmail})</span>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
