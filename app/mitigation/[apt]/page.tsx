import Link from "next/link"
import { notFound } from "next/navigation"
import { ConsoleChrome, chromeLinkClass } from "@/components/console-chrome"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { aptIdToName, aptMitigationIR, genericPreventionMeasures, isAptId } from "@/lib/data"

type Props = { params: Promise<{ apt: string }> }

export default async function MitigationPage({ params }: Props) {
  const { apt } = await params
  if (!isAptId(apt)) notFound()
  const content = aptMitigationIR[apt]
  const sections = [
    { title: "Prevention for this group", items: content.prevention, ordered: false },
    { title: "Incident response playbook", items: content.incidentResponse, ordered: true },
    { title: "Baseline hardening", items: genericPreventionMeasures, ordered: false },
  ]

  return (
    <>
      <ConsoleChrome
        nav={
          <Link href="/dashboard?tab=apts" className={chromeLinkClass}>
            ← Dashboard
          </Link>
        }
        actions={
          <Link href={`/rules/${apt}`} className={chromeLinkClass}>
            Detection rules
          </Link>
        }
      />
      <main className="mx-auto max-w-6xl px-6 py-8">
        <h1 className="text-xl font-semibold md:text-2xl">{aptIdToName[apt]}</h1>
        <p className="mt-1 text-sm text-muted-foreground">Prevention controls and an incident response playbook.</p>
        <div className="mt-6 space-y-6">
          {sections.map(({ title, items, ordered }) => {
            const List = ordered ? "ol" : "ul"
            return (
              <Card key={title}>
                <CardHeader className="pb-2">
                  <CardTitle className="text-base">{title}</CardTitle>
                </CardHeader>
                <CardContent>
                  <List
                    className={`${ordered ? "list-decimal" : "list-disc"} space-y-1 pl-5 text-sm text-muted-foreground`}
                  >
                    {items.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </List>
                </CardContent>
              </Card>
            )
          })}
        </div>
      </main>
    </>
  )
}
