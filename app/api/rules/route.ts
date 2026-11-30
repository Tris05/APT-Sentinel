import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { compileSigmaToElk, validateElkQuery, validateSigmaYaml } from "@/lib/sigma-converter"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"
import type { AptId, PhaseId } from "@/lib/data"
import type { StoredRule } from "@/lib/types"

export async function GET() {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  const store = await readStore()
  return NextResponse.json({
    rules: store.rules,
    syncLogs: store.syncLogs,
    intelIndicators: store.intelIndicators,
    feedback: store.feedback,
    lastGithubSyncAt: store.lastGithubSyncAt,
    lastIntelPullAt: store.lastIntelPullAt,
  })
}

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as {
      title?: string
      format?: "elk" | "sigma"
      query?: string
      aptId?: AptId | ""
      phaseId?: PhaseId | ""
    }

    const format = body.format === "sigma" ? "sigma" : "elk"
    const rawQuery = (body.query || "").trim()

    if (!rawQuery) {
      return NextResponse.json({ error: "Rule content is required." }, { status: 400 })
    }

    let elkQuery = rawQuery
    let sigmaYaml: string | undefined
    let mitreTechniques: string[] = []
    let warnings: string[] = []
    let derivedTitle = (body.title || "").trim()
    let level: StoredRule["level"] = "medium"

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
      warnings = [...validation.warnings, ...compiled.warnings]
      derivedTitle = derivedTitle || compiled.title || "Custom Sigma Rule"
      level = compiled.level || "medium"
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
        `Custom ${body.aptId ? body.aptId.toUpperCase() : body.phaseId || "ELK"} Rule`
    }

    const now = new Date().toISOString()
    const newRule: StoredRule = {
      id: `manual-${crypto.randomUUID().slice(0, 8)}`,
      title: derivedTitle,
      aptId: body.aptId || undefined,
      phaseId: body.phaseId || undefined,
      format,
      elkQuery,
      sigmaYaml,
      source: "manual",
      status: "active",
      level,
      mitreTechniques,
      confidenceModifier: 0,
      author: auth.session.email,
      createdAt: now,
      updatedAt: now,
    }

    await updateStore((store) => {
      store.rules.unshift(newRule)
      appendSyncLog(store, {
        category: "manual-rule",
        message: `Validated & deployed ${format.toUpperCase()} rule "${newRule.title}" (${newRule.id}) -> ${elkQuery.slice(0, 80)}`,
        status: "success",
        actor: auth.session.email,
      })
    })

    return NextResponse.json({ rule: newRule, warnings }, { status: 201 })
  } catch {
    return NextResponse.json({ error: "Invalid rule submission payload." }, { status: 400 })
  }
}
