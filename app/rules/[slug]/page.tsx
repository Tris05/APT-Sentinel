import Link from "next/link"
import { notFound, redirect } from "next/navigation"
import { ConsoleChrome, chromeLinkClass } from "@/components/console-chrome"
import { RuleCardActions } from "@/components/rule-card-actions"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { getCurrentUser } from "@/lib/auth-server"
import { aptIdToName, aptRules, isAptId, isPhaseId, phaseSlugToTitle, phases } from "@/lib/data"
import { readStore } from "@/lib/store"

type Props = { params: Promise<{ slug: string }> }

export default async function RulesPage({ params }: Props) {
  const { slug } = await params
  const aptId = isAptId(slug) ? slug : null
  const phaseId = isPhaseId(slug) ? slug : null
  if (!aptId && !phaseId) notFound()
  // The middleware already checks this. Repeating it here keeps rules private if it is ever bypassed.
  if (!(await getCurrentUser())) redirect(`/login?next=/rules/${slug}`)

  const store = await readStore()
  const matching = store.rules.filter((r) => (aptId ? r.aptId === aptId : r.phaseId === phaseId))
  const active = matching.filter((r) => r.status === "active")
  const disabled = matching.length - active.length

  return (
    <>
      <ConsoleChrome
        nav={
          <Link href={`/dashboard?tab=${aptId ? "apts" : "intro"}`} className={chromeLinkClass}>
            ← Dashboard
          </Link>
        }
        actions={
          aptId && (
            <Link href={`/mitigation/${aptId}`} className={chromeLinkClass}>
              Mitigation and response
            </Link>
          )
        }
      />
      <main className="mx-auto max-w-6xl px-6 py-8">
        <h1 className="text-xl font-semibold md:text-2xl">{aptId ? aptIdToName[aptId] : phaseSlugToTitle[phaseId!]}</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          {phaseId && `${phases.find((p) => p.id === phaseId)!.description}. `}
          {active.length} active detection rule{active.length === 1 ? "" : "s"}
          {disabled > 0 && `, ${disabled} disabled`}.
        </p>

        <div className="mt-6 space-y-6">
          {aptId && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-base">Overview</CardTitle>
              </CardHeader>
              <CardContent>
                <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
                  {aptRules[aptId].overview.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </CardContent>
            </Card>
          )}

          {active.length === 0 && (
            <p className="rounded-md border border-dashed p-6 text-sm text-muted-foreground">
              Every rule here is disabled. Enable them from the{" "}
              <Link href="/dashboard?tab=auto" className="text-primary underline underline-offset-4">
                rule inventory
              </Link>
              .
            </p>
          )}
          {active.map((r) => (
            <Card key={r.id}>
              <CardHeader className="pb-2">
                <CardTitle className="text-base">{r.title}</CardTitle>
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
