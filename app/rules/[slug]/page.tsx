import { notFound } from "next/navigation"
import { aptRules, aptIdToName, phases, phaseSlugToTitle } from "@/lib/data"
import { readStore } from "@/lib/store"
import { RuleCardActions } from "@/components/rule-card-actions"
import Link from "next/link"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

export const dynamic = "force-dynamic"

type Props = { params: Promise<{ slug: string }> }

export default async function RulesPage({ params }: Props) {
  const { slug } = await params
  const store = await readStore()

  const isPhase = phases.find((p) => p.id === slug)
  if (isPhase) {
    const dynamicPhaseRules = store.rules.filter(
      (r) => r.phaseId === isPhase.id && r.status !== "deprecated",
    )
    const displayRules =
      dynamicPhaseRules.length > 0
        ? dynamicPhaseRules
        : isPhase.rules.map((r, i) => ({
            id: `static-${isPhase.id}-${i}`,
            title: `Rule #${i + 1}`,
            elkQuery: r.query.replace(/^kql\s+/i, "").trim(),
            sigmaYaml: undefined,
            source: "builtin" as const,
            mitreTechniques: [],
            confidenceModifier: 0,
          }))

    return (
      <>
        <header className="sticky top-0 z-50 border-b border-border/40 bg-blue-700 text-white backdrop-blur supports-[backdrop-filter]:bg-blue-700/95">
          <div className="mx-auto max-w-6xl px-6 py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <img src="/apt-sentinel-logo.jpg" alt="APT Sentinel" className="h-8 w-8 rounded-sm" />
              <Link
                href="/dashboard"
                aria-label="Back to dashboard"
                className="inline-flex h-8 items-center rounded-md px-3 text-xs bg-white/10 hover:bg-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
              >
                {"← Back"}
              </Link>
              <div className="flex flex-col">
                <h1 className="text-lg font-semibold tracking-tight">APT Sentinel</h1>
                <span className="text-[11px] text-white/80">Threat Detection & Response Console</span>
              </div>
            </div>
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-6 py-8">
          <div className="mb-6">
            <h1 className="text-xl md:text-2xl font-semibold">{phaseSlugToTitle[isPhase.id]}</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              {displayRules.length} active ELK KQL/EQL detection rule(s) mapped to this lifecycle phase (including synced & custom rules).
            </p>
          </div>
          <div className="space-y-6">
            {displayRules.map((r) => (
              <Card key={r.id} className="border border-blue-100/60">
                <CardHeader className="pb-2">
                  <CardTitle className="text-base text-blue-500 dark:text-blue-400">{r.title}</CardTitle>
                </CardHeader>
                <CardContent>
                  <RuleCardActions
                    elkQuery={r.elkQuery}
                    sigmaYaml={r.sigmaYaml}
                    source={r.source}
                    mitreTechniques={r.mitreTechniques}
                    confidenceModifier={r.confidenceModifier}
                  />
                </CardContent>
              </Card>
            ))}
          </div>
        </main>
      </>
    )
  }

  const aptKey = slug as keyof typeof aptRules
  const apt = aptRules[aptKey]
  if (apt) {
    const dynamicAptRules = store.rules.filter(
      (r) => r.aptId === aptKey && r.status !== "deprecated",
    )
    const displayRules =
      dynamicAptRules.length > 0
        ? dynamicAptRules
        : apt.rules.map((r, i) => ({
            id: `static-${aptKey}-${i}`,
            title: r.title || `Rule #${i + 1}`,
            elkQuery: r.query.replace(/^kql\s+/i, "").trim(),
            sigmaYaml: undefined,
            source: "builtin" as const,
            mitreTechniques: [],
            confidenceModifier: 0,
          }))

    return (
      <>
        <header className="sticky top-0 z-50 border-b border-border/40 bg-blue-700 text-white backdrop-blur supports-[backdrop-filter]:bg-blue-700/95">
          <div className="mx-auto max-w-6xl px-6 py-4 flex items-center justify-between">
            <div className="flex items-center gap-3">
              <img src="/apt-sentinel-logo.jpg" alt="APT Sentinel" className="h-8 w-8 rounded-sm" />
              <Link
                href="/dashboard"
                aria-label="Back to dashboard"
                className="inline-flex h-8 items-center rounded-md px-3 text-xs bg-white/10 hover:bg-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
              >
                {"← Back"}
              </Link>
              <div className="flex flex-col">
                <h1 className="text-lg font-semibold tracking-tight">APT Sentinel</h1>
                <span className="text-[11px] text-white/80">Threat Detection & Response Console</span>
              </div>
            </div>
            <Link
              href={`/mitigation/${aptKey}`}
              className="inline-flex h-8 items-center rounded-md bg-white/15 px-3 text-xs hover:bg-white/25"
            >
              View Mitigation & IR →
            </Link>
          </div>
        </header>
        <main className="mx-auto max-w-6xl px-6 py-8">
          <div className="mb-6">
            <h1 className="text-xl md:text-2xl font-semibold">{aptIdToName[aptKey]}</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              {displayRules.length} active detection rule(s) including custom & synced rules.
            </p>
          </div>

          <div className="space-y-6">
            <Card className="border border-blue-100/60">
              <CardHeader className="pb-2">
                <CardTitle className="text-base text-blue-500 dark:text-blue-400">Overview</CardTitle>
              </CardHeader>
              <CardContent>
                <ul className="mt-2 list-disc pl-5 text-sm text-muted-foreground space-y-1">
                  {apt.overview.map((o, idx) => (
                    <li key={idx}>{o}</li>
                  ))}
                </ul>
              </CardContent>
            </Card>

            {displayRules.map((r) => (
              <Card key={r.id} className="border border-blue-100/60">
                <CardHeader className="pb-2">
                  <CardTitle className="text-base text-blue-500 dark:text-blue-400">{r.title}</CardTitle>
                </CardHeader>
                <CardContent>
                  <RuleCardActions
                    elkQuery={r.elkQuery}
                    sigmaYaml={r.sigmaYaml}
                    source={r.source}
                    mitreTechniques={r.mitreTechniques}
                    confidenceModifier={r.confidenceModifier}
                  />
                </CardContent>
              </Card>
            ))}
          </div>
        </main>
      </>
    )
  }

  return notFound()
}
