import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { blocklistCounts, loadBlocklists } from "@/lib/blocklists"
import { isAptId, isPhaseId } from "@/lib/data"
import { attributionFromTags, compileSigmaToElk, parseSigmaDocument, validateElkQuery, validateSigmaYaml } from "@/lib/sigma-converter"
import { FEEDS, isFeedOn } from "@/lib/feed-catalog"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"
import type { StoredRule } from "@/lib/types"

/** The browser only lists the newest. All of them are used for matching. */
const MAX_LISTED_INDICATORS = 200

const LEVELS = ["low", "medium", "high", "critical"] as const

export async function GET() {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const [store, { file: blocklists }] = await Promise.all([readStore(), loadBlocklists()])
  const counts: Record<string, number> = { ...blocklistCounts(blocklists) }
  for (const { source } of store.intelIndicators) counts[source] = (counts[source] ?? 0) + 1
  const newest = [...store.intelIndicators].sort((a, b) =>
    (b.publishedAt ?? b.fetchedAt).localeCompare(a.publishedAt ?? a.fetchedAt),
  )
  return NextResponse.json({
    rules: store.rules,
    syncLogs: store.syncLogs,
    intelIndicators: newest.slice(0, MAX_LISTED_INDICATORS),
    feeds: FEEDS.map((feed) => ({
      id: feed.id,
      on: isFeedOn(store.intelFeeds, feed),
      missingKey: Boolean(feed.requires && !process.env[feed.requires]),
      count: counts[feed.id] ?? 0,
    })),
    feedback: store.feedback,
    lastGithubSyncAt: store.lastGithubSyncAt,
    lastIntelPullAt: store.lastIntelPullAt,
    autoSync: store.autoSync,
  })
}

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{
    title: string
    format: "elk" | "sigma"
    query: string
    aptId: string
    phaseId: string
    level: string
  }>(request)
  const format = body?.format === "sigma" ? "sigma" : "elk"
  const rawQuery = String(body?.query || "").trim()
  if (!rawQuery) return jsonError("Rule content is required.", 400)
  if (body?.aptId && !isAptId(body.aptId)) return jsonError("Unknown APT group.", 400)
  if (body?.phaseId && !isPhaseId(body.phaseId)) return jsonError("Unknown lifecycle phase.", 400)
  if (body?.level && !LEVELS.includes(body.level as (typeof LEVELS)[number])) return jsonError("Unknown severity.", 400)
  let aptId = isAptId(body?.aptId) ? body.aptId : undefined
  let phaseId = isPhaseId(body?.phaseId) ? body.phaseId : undefined

  let elkQuery = rawQuery
  let sigmaYaml: string | undefined
  let mitreTechniques: string[] = []
  let warnings: string[] = []
  let derivedTitle = String(body?.title || "").trim().slice(0, 200)
  let level: StoredRule["level"]

  if (format === "sigma") {
    const validation = validateSigmaYaml(rawQuery)
    if (!validation.valid) {
      return NextResponse.json(
        { error: "Sigma validation failed", details: validation.errors, warnings: validation.warnings },
        { status: 422 },
      )
    }
    const compiled = compileSigmaToElk(rawQuery)
    if (!compiled.success || !compiled.output) {
      return NextResponse.json(
        { error: "Sigma compilation failed", details: compiled.errors },
        { status: 422 },
      )
    }
    sigmaYaml = rawQuery
    elkQuery = compiled.output
    mitreTechniques = compiled.mitreTechniques
    warnings = validation.warnings
    // Explicit choices in the form win over the rule's own ATT&CK tags.
    const tagged = attributionFromTags(parseSigmaDocument(rawQuery).tags)
    aptId ??= tagged.aptId
    phaseId ??= tagged.phaseId
    derivedTitle = derivedTitle || compiled.title || "Custom Sigma Rule"
    level = compiled.level
  } else {
    const validation = validateElkQuery(rawQuery)
    if (!validation.valid) {
      return NextResponse.json(
        { error: "ELK KQL/EQL validation failed", details: validation.errors, warnings: validation.warnings },
        { status: 422 },
      )
    }
    elkQuery = rawQuery.replace(/^kql\s+/i, "").trim()
    mitreTechniques = validation.extractedTechniques
    warnings = validation.warnings
    derivedTitle =
      derivedTitle ||
      `Custom ${aptId ? aptId.toUpperCase() : phaseId || "ELK"} Rule`
  }

  const now = new Date().toISOString()
  const newRule: StoredRule = {
    id: `manual-${crypto.randomUUID().slice(0, 8)}`,
    title: derivedTitle,
    aptId,
    phaseId,
    format,
    elkQuery,
    sigmaYaml,
    source: "manual",
    status: "active",
    level: (body?.level as StoredRule["level"]) || level || "medium",
    mitreTechniques,
    confidenceModifier: 0,
    author: auth.user.email,
    createdAt: now,
    updatedAt: now,
  }

  await updateStore((store) => {
    store.rules.unshift(newRule)
    appendSyncLog(store, {
      category: "manual-rule",
      message: `Validated & deployed ${format.toUpperCase()} rule "${newRule.title}" (${newRule.id}) -> ${elkQuery.slice(0, 80)}`,
      status: "success",
      actor: auth.user.email,
    })
  })

  return NextResponse.json({ rule: newRule, warnings }, { status: 201 })
}
