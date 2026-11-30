"use client"

import { useCallback, useEffect, useState } from "react"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import type { FeedbackEntry, IntelIndicator, StoredRule, SyncLogEntry } from "@/lib/types"

const DEFAULT_SIGMA_SAMPLE = `title: Suspicious PowerShell Encoded Command
id: 12345678-1234-1234-1234-123456789012
status: test
description: Detects PowerShell encoded command execution
author: APT Sentinel
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - '-EncodedCommand'
      - '-enc'
  filter:
    User: 'SYSTEM'
  condition: selection and not filter
level: high`

export function AutoRuleUpdateTab() {
  const [rules, setRules] = useState<StoredRule[]>([])
  const [syncLog, setSyncLog] = useState<SyncLogEntry[]>([])
  const [intel, setIntel] = useState<IntelIndicator[]>([])
  const [feedbackList, setFeedbackList] = useState<FeedbackEntry[]>([])

  // GitHub sync state
  const [githubRepo, setGithubRepo] = useState("SigmaHQ/sigma")
  const [githubDir, setGithubDir] = useState("rules/windows/process_creation")
  const [syncingGithub, setSyncingGithub] = useState(false)
  const [syncBanner, setSyncBanner] = useState<string | null>(null)

  // Intel pull state
  const [pullingIntel, setPullingIntel] = useState(false)
  const [intelBanner, setIntelBanner] = useState<string | null>(null)

  // Manual rule state
  const [ruleTitle, setRuleTitle] = useState("")
  const [selectedApt, setSelectedApt] = useState("")
  const [selectedPhase, setSelectedPhase] = useState("")
  const [ruleInputType, setRuleInputType] = useState<"elk" | "sigma">("elk")
  const [manualRule, setManualRule] = useState("")
  const [manualSigmaRule, setManualSigmaRule] = useState("")
  const [ruleMessage, setRuleMessage] = useState<{ type: "ok" | "err"; text: string } | null>(null)
  const [submittingRule, setSubmittingRule] = useState(false)

  // Bidirectional Sigma <-> ELK converter
  const [showConverter, setShowConverter] = useState(true)
  const [sigmaRule, setSigmaRule] = useState(DEFAULT_SIGMA_SAMPLE)
  const [elkQuery, setElkQuery] = useState("")
  const [converterError, setConverterError] = useState<string | null>(null)
  const [converting, setConverting] = useState(false)

  // Feedback state
  const [feedback, setFeedback] = useState("")
  const [verdict, setVerdict] = useState<"approve" | "tune" | "discard">("approve")
  const [feedbackTargetRuleId, setFeedbackTargetRuleId] = useState("")
  const [feedbackSubmitted, setFeedbackSubmitted] = useState(false)
  const [submittingFeedback, setSubmittingFeedback] = useState(false)

  const loadState = useCallback(async () => {
    const res = await fetch("/api/rules", { cache: "no-store" })
    if (!res.ok) return
    const data = (await res.json()) as {
      rules: StoredRule[]
      syncLogs: SyncLogEntry[]
      intelIndicators: IntelIndicator[]
      feedback: FeedbackEntry[]
    }
    setRules(data.rules || [])
    setSyncLog(data.syncLogs || [])
    setIntel(data.intelIndicators || [])
    setFeedbackList(data.feedback || [])
  }, [])

  useEffect(() => {
    loadState()
  }, [loadState])

  async function syncFromGithub() {
    setSyncingGithub(true)
    setSyncBanner(null)
    try {
      const res = await fetch("/api/sync/github", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo: githubRepo, directory: githubDir, limit: 6 }),
      })
      const data = (await res.json()) as {
        error?: string
        fetchedCount?: number
        addedCount?: number
        updatedCount?: number
      }
      if (!res.ok) {
        setSyncBanner(`GitHub sync failed: ${data.error || "Unknown error"}`)
      } else {
        setSyncBanner(
          `Synced ${data.fetchedCount} Sigma file(s) from ${githubRepo}: ${data.addedCount} added, ${data.updatedCount} updated.`,
        )
      }
      await loadState()
    } finally {
      setSyncingGithub(false)
    }
  }

  async function pullIntel() {
    setPullingIntel(true)
    setIntelBanner(null)
    try {
      const res = await fetch("/api/intel/pull", { method: "POST" })
      const data = (await res.json()) as {
        error?: string
        sourcesSucceeded?: string[]
        totalRetrieved?: number
        addedCount?: number
      }
      if (!res.ok) {
        setIntelBanner(`Intel pull failed: ${data.error || "Unknown error"}`)
      } else {
        setIntelBanner(
          `Pulled ${data.totalRetrieved} live IOC(s) from ${data.sourcesSucceeded?.join(", ")} (${data.addedCount} new).`,
        )
      }
      await loadState()
    } finally {
      setPullingIntel(false)
    }
  }

  async function runConversion(direction: "sigma-to-elk" | "elk-to-sigma", inputText: string) {
    setConverting(true)
    setConverterError(null)
    try {
      const res = await fetch("/api/rules/convert", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          direction,
          input: inputText,
          title: ruleTitle || undefined,
          aptId: selectedApt || undefined,
          phaseId: selectedPhase || undefined,
        }),
      })
      const data = (await res.json()) as {
        error?: string
        output?: string
        warnings?: string[]
      }
      if (!res.ok) {
        setConverterError(data.error || "Conversion failed")
        return null
      }
      if (data.warnings && data.warnings.length > 0) {
        setConverterError(`Warnings: ${data.warnings.join(" | ")}`)
      }
      return data.output || ""
    } finally {
      setConverting(false)
    }
  }

  async function convertWorkbench(direction: "sigma-to-elk" | "elk-to-sigma") {
    const input = direction === "sigma-to-elk" ? sigmaRule : elkQuery
    const out = await runConversion(direction, input)
    if (out !== null) {
      if (direction === "sigma-to-elk") setElkQuery(out)
      else setSigmaRule(out)
    }
  }

  async function convertManualRule() {
    if (ruleInputType === "sigma") {
      const out = await runConversion("sigma-to-elk", manualSigmaRule)
      if (out !== null) {
        setManualRule(out)
        setRuleInputType("elk")
      }
    } else {
      const out = await runConversion("elk-to-sigma", manualRule)
      if (out !== null) {
        setManualSigmaRule(out)
        setRuleInputType("sigma")
      }
    }
  }

  async function handleSubmit() {
    setSubmittingRule(true)
    setRuleMessage(null)
    try {
      const query = ruleInputType === "elk" ? manualRule : manualSigmaRule
      const res = await fetch("/api/rules", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          title: ruleTitle.trim() || undefined,
          format: ruleInputType,
          query,
          aptId: selectedApt || undefined,
          phaseId: selectedPhase || undefined,
        }),
      })
      const data = (await res.json()) as {
        error?: string
        details?: string[]
        rule?: StoredRule
      }
      if (!res.ok) {
        setRuleMessage({
          type: "err",
          text: `${data.error || "Validation failed"}${data.details?.length ? `: ${data.details.join("; ")}` : ""}`,
        })
      } else {
        setRuleMessage({
          type: "ok",
          text: `Rule "${data.rule?.title}" validated & deployed (${data.rule?.id}).`,
        })
        setRuleTitle("")
        setManualRule("")
        setManualSigmaRule("")
        setSelectedApt("")
        setSelectedPhase("")
        await loadState()
      }
    } finally {
      setSubmittingRule(false)
    }
  }

  async function handleFeedbackSubmit() {
    if (!feedback.trim()) return
    setSubmittingFeedback(true)
    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          verdict,
          targetType: feedbackTargetRuleId ? "rule" : "general",
          targetId: feedbackTargetRuleId || undefined,
          comment: feedback,
        }),
      })
      if (res.ok) {
        setFeedback("")
        setFeedbackSubmitted(true)
        setTimeout(() => setFeedbackSubmitted(false), 3000)
        await loadState()
      }
    } finally {
      setSubmittingFeedback(false)
    }
  }

  return (
    <div className="space-y-6">
      {/* Live GitHub Sync & Live Threat Intel Pull */}
      <div className="grid md:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Auto-Sync Sigma Rules from GitHub</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-2">
              <input
                type="text"
                value={githubRepo}
                onChange={(e) => setGithubRepo(e.target.value)}
                aria-label="GitHub repository"
                className="h-9 rounded-md border bg-background px-2.5 text-xs font-mono"
              />
              <input
                type="text"
                value={githubDir}
                onChange={(e) => setGithubDir(e.target.value)}
                aria-label="Rules directory"
                className="h-9 rounded-md border bg-background px-2.5 text-xs font-mono"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={syncFromGithub}
                disabled={syncingGithub}
                className="inline-flex h-9 items-center rounded-md bg-primary px-3 text-xs text-primary-foreground disabled:opacity-50"
              >
                {syncingGithub ? "Fetching & Compiling..." : "Fetch & Compile GitHub Sigma Rules"}
              </button>
              <button
                type="button"
                onClick={() => setShowConverter((v) => !v)}
                className="inline-flex h-9 items-center rounded-md border border-input px-3 text-xs hover:bg-accent"
              >
                {showConverter ? "Hide Converter" : "Open Sigma ↔ ELK Compiler"}
              </button>
            </div>
            {syncBanner && <p className="text-xs rounded border bg-muted/40 p-2">{syncBanner}</p>}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Live Threat Intel Enrichment (CISA KEV / Feodo / OTX)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <button
              type="button"
              onClick={pullIntel}
              disabled={pullingIntel}
              className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
            >
              {pullingIntel ? "Pulling Live Feeds..." : "Pull Latest Live Indicators"}
            </button>
            {intelBanner && <p className="text-xs rounded border bg-muted/40 p-2">{intelBanner}</p>}
            <div className="max-h-48 overflow-auto space-y-2 text-xs">
              {intel.length === 0 ? (
                <p className="text-muted-foreground">No threat indicators pulled yet. Click above to fetch live CISA KEV & Abuse.ch Feodo feeds.</p>
              ) : (
                intel.slice(0, 12).map((item) => (
                  <div key={item.id} className="rounded border p-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold">{item.value}</span>
                      <span className="rounded bg-secondary px-1.5 py-0.5 text-[10px]">
                        {item.source} · {item.severity}
                      </span>
                    </div>
                    <div className="text-muted-foreground mt-0.5">{item.title}</div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Bidirectional Sigma <-> ELK Compiler Workbench */}
      {showConverter && (
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Sigma YAML ↔ ELK EQL/KQL Compiler (js-yaml AST)</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="grid md:grid-cols-2 gap-4">
              <div>
                <label className="text-sm font-medium">Sigma YAML</label>
                <textarea
                  value={sigmaRule}
                  onChange={(e) => setSigmaRule(e.target.value)}
                  className="mt-1 w-full min-h-[210px] rounded-md border border-input bg-background p-3 text-xs font-mono"
                  placeholder="Paste Sigma YAML rule..."
                />
              </div>
              <div>
                <label className="text-sm font-medium">Compiled ELK Query</label>
                <textarea
                  value={elkQuery}
                  onChange={(e) => setElkQuery(e.target.value)}
                  className="mt-1 w-full min-h-[210px] rounded-md border border-input bg-background p-3 text-xs font-mono"
                  placeholder="Compiled ELK query appears here..."
                />
              </div>
            </div>
            {converterError && (
              <div className="rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs">
                {converterError}
              </div>
            )}
            <div className="flex flex-wrap justify-between gap-2">
              <div className="flex gap-2">
                <button
                  type="button"
                  disabled={converting || !sigmaRule.trim()}
                  onClick={() => convertWorkbench("sigma-to-elk")}
                  className="inline-flex h-9 items-center rounded-md bg-blue-600 px-3 text-xs text-white hover:bg-blue-700 disabled:opacity-50"
                >
                  Compile Sigma → ELK
                </button>
                <button
                  type="button"
                  disabled={converting || !elkQuery.trim()}
                  onClick={() => convertWorkbench("elk-to-sigma")}
                  className="inline-flex h-9 items-center rounded-md border px-3 text-xs hover:bg-accent disabled:opacity-50"
                >
                  Reverse Compile ELK → Sigma
                </button>
              </div>
              <button
                type="button"
                onClick={() => {
                  if (elkQuery) {
                    setManualRule(elkQuery)
                    setRuleInputType("elk")
                  } else if (sigmaRule) {
                    setManualSigmaRule(sigmaRule)
                    setRuleInputType("sigma")
                  }
                }}
                className="inline-flex h-9 items-center rounded-md bg-primary px-3 text-xs text-primary-foreground"
              >
                Copy to Manual Rule Form
              </button>
            </div>
          </CardContent>
        </Card>
      )}

      {/* Manual Rule Addition & Syntax Validation */}
      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">Manual Rule Validation & Deployment</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="grid md:grid-cols-3 gap-4">
            <div>
              <label className="text-sm font-medium">Rule Title</label>
              <input
                type="text"
                value={ruleTitle}
                onChange={(e) => setRuleTitle(e.target.value)}
                placeholder="e.g. Custom Certutil Decode Hunt"
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              />
            </div>
            <div>
              <label className="text-sm font-medium">Target APT Group</label>
              <select
                value={selectedApt}
                onChange={(e) => setSelectedApt(e.target.value)}
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">Select APT Group (optional)</option>
                <option value="apt29">APT29 (Cozy Bear)</option>
                <option value="apt28">APT28 (Fancy Bear)</option>
                <option value="apt10">APT10 (Stone Panda)</option>
                <option value="volt-typhoon">Volt Typhoon</option>
                <option value="oilrig">OilRig (APT34)</option>
              </select>
            </div>
            <div>
              <label className="text-sm font-medium">Target Phase</label>
              <select
                value={selectedPhase}
                onChange={(e) => setSelectedPhase(e.target.value)}
                className="mt-1 h-9 w-full rounded-md border border-input bg-background px-3 text-sm"
              >
                <option value="">Select Phase (optional)</option>
                <option value="reconnaissance">Reconnaissance</option>
                <option value="initial-access">Initial Access</option>
                <option value="execution">Execution</option>
                <option value="persistence">Persistence</option>
                <option value="privilege-escalation">Privilege Escalation</option>
                <option value="lateral-movement">Lateral Movement</option>
                <option value="discovery">Discovery</option>
                <option value="exfiltration">Exfiltration</option>
                <option value="impact-cleanup">Impact/Clean-up</option>
              </select>
            </div>
          </div>

          <div>
            <div className="flex items-center justify-between mb-2">
              <label className="text-sm font-medium">
                Rule Query ({ruleInputType === "elk" ? "ELK KQL/EQL" : "Sigma YAML"})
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
                  ELK KQL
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
                value={manualRule}
                onChange={(e) => setManualRule(e.target.value)}
                placeholder='process where process.name == "certutil.exe" and process.command_line : "*-decode*"'
                className="mt-1 w-full min-h-[120px] rounded-md border border-input bg-background p-3 text-sm font-mono"
              />
            ) : (
              <textarea
                value={manualSigmaRule}
                onChange={(e) => setManualSigmaRule(e.target.value)}
                placeholder="Paste valid Sigma YAML here..."
                className="mt-1 w-full min-h-[120px] rounded-md border border-input bg-background p-3 text-sm font-mono"
              />
            )}
          </div>

          {ruleMessage && (
            <div
              className={`rounded-md border p-3 text-xs ${
                ruleMessage.type === "ok"
                  ? "border-green-500/40 bg-green-500/10 text-green-600 dark:text-green-300"
                  : "border-destructive/40 bg-destructive/10 text-destructive"
              }`}
            >
              {ruleMessage.text}
            </div>
          )}

          <div className="flex justify-between items-center">
            <button
              type="button"
              onClick={convertManualRule}
              disabled={converting || !(ruleInputType === "elk" ? manualRule.trim() : manualSigmaRule.trim())}
              className="inline-flex h-9 items-center rounded-md border border-input px-3 text-xs hover:bg-accent disabled:opacity-50"
            >
              Convert to {ruleInputType === "elk" ? "Sigma" : "ELK KQL"}
            </button>

            <button
              type="button"
              onClick={handleSubmit}
              disabled={submittingRule || !(ruleInputType === "elk" ? manualRule.trim() : manualSigmaRule.trim())}
              className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-xs text-primary-foreground disabled:opacity-50"
            >
              {submittingRule ? "Validating & Deploying..." : "Validate & Deploy Rule"}
            </button>
          </div>
        </CardContent>
      </Card>

      {/* Persisted Audit Log & Analyst Feedback */}
      <div className="grid md:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Persisted Sync & Deployment Log ({rules.length} Total Rules)</CardTitle>
          </CardHeader>
          <CardContent>
            <div className="max-h-72 overflow-auto space-y-2 text-xs">
              {syncLog.length === 0 ? (
                <p className="text-muted-foreground">No activity logged yet.</p>
              ) : (
                syncLog.slice(0, 20).map((entry) => (
                  <div key={entry.id} className="rounded border p-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                      <span className="uppercase font-mono">{entry.category}</span>
                      <span>{new Date(entry.timestamp).toLocaleString()}</span>
                    </div>
                    <div className="mt-1">{entry.message}</div>
                  </div>
                ))
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-base">Analyst Feedback & Rule Tuning</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="text-xs font-medium">Verdict</label>
                <select
                  value={verdict}
                  onChange={(e) => setVerdict(e.target.value as "approve" | "tune" | "discard")}
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                >
                  <option value="approve">Approve (+3% confidence)</option>
                  <option value="tune">Tune Down (-3% confidence)</option>
                  <option value="discard">Discard / Deprecate Rule</option>
                </select>
              </div>
              <div>
                <label className="text-xs font-medium">Target Rule (optional)</label>
                <select
                  value={feedbackTargetRuleId}
                  onChange={(e) => setFeedbackTargetRuleId(e.target.value)}
                  className="mt-1 h-9 w-full rounded-md border bg-background px-2.5 text-xs"
                >
                  <option value="">General Platform Feedback</option>
                  {rules.slice(0, 30).map((r) => (
                    <option key={r.id} value={r.id}>
                      {r.title} ({r.status})
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <textarea
              className="w-full min-h-[96px] rounded-md border border-input bg-background p-3 text-sm"
              value={feedback}
              onChange={(e) => setFeedback(e.target.value)}
              placeholder="Summarize feedback on synced rules, false positives, or threat indicators..."
            />

            {feedbackSubmitted && (
              <div className="flex items-center gap-2 p-2.5 bg-green-500/10 border border-green-500/30 rounded-md text-xs text-green-600 dark:text-green-300">
                Feedback saved and rule tuning applied!
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleFeedbackSubmit}
                disabled={submittingFeedback || !feedback.trim()}
                className="inline-flex h-9 items-center rounded-md bg-primary px-4 text-xs text-primary-foreground disabled:opacity-50"
              >
                {submittingFeedback ? "Saving..." : "Submit Feedback"}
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
