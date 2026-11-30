import { notFound } from "next/navigation"
import { aptIdToName, aptMitigationIR, genericPreventionMeasures } from "@/lib/data"
import Link from "next/link"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

type Props = { params: Promise<{ apt: string }> }

export default async function MitigationPage({ params }: Props) {
  const { apt } = await params
  const key = apt as keyof typeof aptMitigationIR
  const content = aptMitigationIR[key]
  if (!content) return notFound()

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
            href={`/rules/${key}`}
            className="inline-flex h-8 items-center rounded-md bg-white/15 px-3 text-xs hover:bg-white/25"
          >
            View Detection Rules →
          </Link>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8">
        <div className="mb-6">
          <h1 className="text-xl md:text-2xl font-semibold">{aptIdToName[key]}</h1>
          <p className="mt-1 text-sm text-muted-foreground">Targeted prevention controls and incident response playbook.</p>
        </div>
        <div className="space-y-6">
          <Card className="border border-blue-100/60">
            <CardHeader className="pb-2">
              <CardTitle className="text-base text-blue-500 dark:text-blue-400">APT-Specific Prevention</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="mt-1 list-disc pl-5 text-sm text-muted-foreground space-y-1">
                {content.prevention.map((li, i) => (
                  <li key={i}>{li}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
          <Card className="border border-blue-100/60">
            <CardHeader className="pb-2">
              <CardTitle className="text-base text-blue-500 dark:text-blue-400">Incident Response Playbook</CardTitle>
            </CardHeader>
            <CardContent>
              <ol className="mt-1 list-decimal pl-5 text-sm text-muted-foreground space-y-1">
                {content.incidentResponse.map((li, i) => (
                  <li key={i}>{li}</li>
                ))}
              </ol>
            </CardContent>
          </Card>
          <Card className="border border-blue-100/60">
            <CardHeader className="pb-2">
              <CardTitle className="text-base text-blue-500 dark:text-blue-400">Baseline Enterprise Hardening</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="mt-1 list-disc pl-5 text-sm text-muted-foreground space-y-1">
                {genericPreventionMeasures.map((li, i) => (
                  <li key={i}>{li}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
        </div>
      </main>
    </>
  )
}
