import { aptMitigationIR, aptOverviewIntro, aptRules, dataSources, phases } from "./data"
import { attackTechniques } from "./mitre"
import type { IntelIndicator, RagCitation, StoredRule, TelemetryEvent } from "./types"

interface KnowledgeChunk {
  id: string
  sourceType: RagCitation["sourceType"]
  label: string
  text: string
  aptHint?: string
  techniques: string[]
}

function tokenize(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9_.-]+/g, " ")
    .split(/\s+/)
    .filter((t) => t.length >= 2)
}

function buildKnowledgeCorpus(intel: IntelIndicator[]): KnowledgeChunk[] {
  const chunks: KnowledgeChunk[] = []

  for (const [id, technique] of Object.entries(attackTechniques)) {
    chunks.push({
      id: `technique:${id}`,
      sourceType: "mitre_technique",
      label: `MITRE ATT&CK ${id}: ${technique.name}`,
      text: technique.summary,
      techniques: [id],
    })
  }

  for (const p of phases) {
    chunks.push({
      id: `phase:${p.id}`,
      sourceType: "mitre_technique",
      label: `Phase: ${p.name}`,
      text: `${p.name} — ${p.description}. Relevant telemetry and rules cover ${p.rules.length} curated queries.`,
      techniques: p.rules.flatMap((r) => r.techniques),
    })
  }

  for (const [aptId, apt] of Object.entries(aptRules)) {
    chunks.push({
      id: `apt:${aptId}`,
      sourceType: "apt_profile",
      label: `APT Profile: ${apt.name}`,
      text: `${apt.name} typical behaviors: ${apt.overview.join("; ")}.`,
      aptHint: aptId,
      techniques: apt.rules.flatMap((r) => r.title.match(/T\d{4}(?:\.\d{3})?/g) || []),
    })
  }

  for (const row of aptOverviewIntro.topGroupsTable) {
    chunks.push({
      id: `group-meta:${row.group}`,
      sourceType: "apt_profile",
      label: `Attribution: ${row.group}`,
      text: `${row.group} (${row.affiliation}) targets ${row.targets}. Characteristics: ${row.characteristics}.`,
      techniques: [],
    })
  }

  for (const [aptId, ir] of Object.entries(aptMitigationIR)) {
    ir.incidentResponse.forEach((step, idx) => {
      chunks.push({
        id: `ir:${aptId}:${idx}`,
        sourceType: "playbook",
        label: `IR Playbook (${aptId.toUpperCase()} #${idx + 1})`,
        text: step,
        aptHint: aptId,
        techniques: [],
      })
    })
  }

  for (const ds of dataSources.aptSpecific) {
    chunks.push({
      id: `ds:${ds.apt}`,
      sourceType: "mitre_technique",
      label: `Telemetry (${ds.apt})`,
      text: `${ds.apt} requires MITRE data sources ${ds.ds.join(", ")}: ${ds.keyLogs}.`,
      techniques: [],
    })
  }

  for (const item of intel.slice(0, 60)) {
    chunks.push({
      id: `intel:${item.id}`,
      sourceType: "threat_intel",
      label: `${item.source}: ${item.value}`,
      text: `${item.title}. ${item.description}`,
      techniques: [],
    })
  }

  return chunks
}

function scoreChunk(
  chunk: KnowledgeChunk,
  queryTokens: Set<string>,
  techniques: string[],
  aptId?: string,
): number {
  const chunkTokens = tokenize(chunk.text + " " + chunk.label)
  if (chunkTokens.length === 0) return 0

  let overlap = 0
  for (const tok of chunkTokens) {
    if (queryTokens.has(tok)) overlap++
  }
  let score = overlap / Math.sqrt(chunkTokens.length + 4)

  if (aptId && chunk.aptHint === aptId) {
    score += 1.5
  }
  for (const t of techniques) {
    // A chunk about exactly this technique beats one that merely mentions it.
    if (chunk.techniques.includes(t)) score += chunk.techniques.length === 1 ? 2.5 : 1
  }
  return Number(score.toFixed(3))
}

async function tryLlmSynthesis(prompt: string): Promise<string | null> {
  const openaiKey = process.env.OPENAI_API_KEY
  if (openaiKey) {
    try {
      const res = await fetch("https://api.openai.com/v1/chat/completions", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${openaiKey}`,
        },
        body: JSON.stringify({
          model: process.env.OPENAI_MODEL || "gpt-4o-mini",
          messages: [
            {
              role: "system",
              content:
                "You are a SOC threat analyst. Produce a concise 2-3 sentence detection summary grounded strictly in the provided rule clauses, telemetry evidence, and retrieved RAG citations.",
            },
            { role: "user", content: prompt },
          ],
          max_tokens: 180,
          temperature: 0.2,
        }),
        signal: AbortSignal.timeout(6000),
      })
      if (res.ok) {
        const json = (await res.json()) as {
          choices?: Array<{ message?: { content?: string } }>
        }
        const content = json.choices?.[0]?.message?.content?.trim()
        if (content) return content
      }
    } catch {
      // Fallback cleanly to deterministic local RAG synthesis
    }
  }
  return null
}

export async function generateRagExplanation(input: {
  rule: StoredRule
  event: TelemetryEvent
  matchedClauses: string[]
  matchedIntel: IntelIndicator[]
  allIntel: IntelIndicator[]
}): Promise<{ summary: string; ragMode: "local-rag" | "llm-rag"; citations: RagCitation[] }> {
  const { rule, event, matchedClauses, matchedIntel, allIntel } = input
  const corpus = buildKnowledgeCorpus(allIntel)

  const evidenceParts = [
    rule.title,
    rule.description || "",
    rule.aptId || "",
    rule.phaseId || "",
    event.processName || "",
    event.commandLine || "",
    event.destinationIp || "",
    event.destinationDomain || "",
    event.registryPath || "",
    event.fileName || "",
    ...matchedClauses,
  ]
  const queryTokens = new Set(tokenize(evidenceParts.join(" ")))

  const ranked = corpus
    .map((chunk) => ({
      chunk,
      score: scoreChunk(chunk, queryTokens, rule.mitreTechniques, rule.aptId || undefined),
    }))
    .filter((entry) => entry.score > 0.2)
    .sort((a, b) => b.score - a.score)
    .slice(0, 4)

  const citations: RagCitation[] = [
    ...matchedClauses.slice(0, 2).map((clause) => ({
      sourceType: "rule_clause" as const,
      label: `Matched Clause (${rule.title})`,
      excerpt: clause,
      score: 1.0,
    })),
    ...matchedIntel.slice(0, 2).map((ioc) => ({
      sourceType: "threat_intel" as const,
      label: `${ioc.source}: ${ioc.value}`,
      excerpt: ioc.title,
      score: 0.95,
    })),
    ...ranked.map((r) => ({
      sourceType: r.chunk.sourceType,
      label: r.chunk.label,
      excerpt: r.chunk.text,
      score: r.score,
    })),
  ].slice(0, 5)

  const actorDesc = event.processName
    ? `${event.processName}${event.commandLine ? ` (${event.commandLine.slice(0, 80)})` : ""}`
    : event.destinationIp
      ? `network flow to ${event.destinationIp}:${event.destinationPort || "*"}`
      : event.registryPath || event.fileName || event.category

  const techniqueTag =
    rule.mitreTechniques.length > 0 ? ` [${rule.mitreTechniques.join(", ")}]` : ""
  const intelNote =
    matchedIntel.length > 0
      ? ` Correlated with ${matchedIntel[0].source} IOC (${matchedIntel[0].value}).`
      : ""
  const playbookChunk = citations.find((c) => c.sourceType === "playbook")
  const playbookNote = playbookChunk ? ` Recommended IR: ${playbookChunk.excerpt}.` : ""

  const deterministicSummary = `${rule.title}${techniqueTag} triggered on ${event.deviceId} via ${actorDesc} matching ${matchedClauses.length} rule clause(s): ${matchedClauses.slice(0, 2).join(" & ")}.${intelNote}${playbookNote}`

  const llmPrompt = `Rule: ${rule.title}\nDevice: ${event.deviceId}\nMatched Clauses: ${matchedClauses.join("; ")}\nEvent: ${JSON.stringify(
    {
      category: event.category,
      processName: event.processName,
      commandLine: event.commandLine,
      destinationIp: event.destinationIp,
      destinationPort: event.destinationPort,
      registryPath: event.registryPath,
    },
  )}\nRetrieved Context:\n${citations.map((c) => `- [${c.label}] ${c.excerpt}`).join("\n")}`

  const llmResult = await tryLlmSynthesis(llmPrompt)
  if (llmResult) {
    return { summary: llmResult, ragMode: "llm-rag", citations }
  }

  return {
    summary: deterministicSummary,
    ragMode: "local-rag",
    citations,
  }
}
