"use client"

import { useState } from "react"

export function RuleCardActions({
  elkQuery,
  sigmaYaml,
  source,
  mitreTechniques,
  confidenceModifier,
}: {
  elkQuery: string
  sigmaYaml?: string
  source?: string
  mitreTechniques?: string[]
  confidenceModifier?: number
}) {
  const [copied, setCopied] = useState(false)
  const [showSigma, setShowSigma] = useState(false)

  async function copyQuery() {
    try {
      await navigator.clipboard.writeText(showSigma && sigmaYaml ? sigmaYaml : elkQuery)
      setCopied(true)
      setTimeout(() => setCopied(false), 1800)
    } catch {}
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5 text-xs">
          {source && (
            <span className="rounded bg-secondary px-2 py-0.5 text-secondary-foreground">
              Source: {source}
            </span>
          )}
          {typeof confidenceModifier === "number" && confidenceModifier !== 0 && (
            <span className="rounded bg-blue-500/15 px-2 py-0.5 text-blue-600 dark:text-blue-300">
              Tuning: {confidenceModifier > 0 ? `+${confidenceModifier}` : confidenceModifier}%
            </span>
          )}
          {mitreTechniques?.map((t) => (
            <span key={t} className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-amber-700 dark:text-amber-300">
              {t}
            </span>
          ))}
        </div>
        <div className="flex items-center gap-2">
          {sigmaYaml && (
            <button
              type="button"
              onClick={() => setShowSigma((v) => !v)}
              className="inline-flex h-7 items-center rounded border px-2.5 text-xs hover:bg-accent"
            >
              {showSigma ? "View ELK Query" : "View Sigma YAML"}
            </button>
          )}
          <button
            type="button"
            onClick={copyQuery}
            className="inline-flex h-7 items-center rounded border px-2.5 text-xs hover:bg-accent"
          >
            {copied ? "Copied!" : "Copy"}
          </button>
        </div>
      </div>

      <pre className="rounded-lg border bg-muted/30 p-4 overflow-x-auto text-sm font-mono">
        <code>{showSigma && sigmaYaml ? sigmaYaml : elkQuery}</code>
      </pre>
    </div>
  )
}
