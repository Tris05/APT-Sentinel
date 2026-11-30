"use client"

import Link from "next/link"
import { aptOverviewIntro, phases } from "@/lib/data"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"

export function IntroTab() {
  const phaseIconMap: Record<string, string> = {
    reconnaissance: "/images/phases/reconnaissance.jpg",
    "initial-access": "/images/phases/initial-access.jpg",
    execution: "/images/phases/execution.jpg",
    persistence: "/images/phases/persistence.jpg",
    "privilege-escalation": "/images/phases/privilege-escalation.jpg",
    "lateral-movement": "/images/phases/lateral-movement.jpg",
    discovery: "/images/phases/discovery.jpg",
    exfiltration: "/images/phases/exfiltration.jpg",
    "impact-cleanup": "/images/phases/impact.jpg",
  }

  return (
    <div className="space-y-8">
      <div className="grid md:grid-cols-2 gap-6">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-blue-500 dark:text-blue-400">Overview: Advanced Persistent Threats</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-[auto,1fr] gap-4">
            <img
              src="/images/illustrations/cybersecurity-shield-illustration.jpg"
              alt="Cybersecurity shield"
              className="h-18 w-18 rounded-md object-cover"
            />
            <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
              {aptOverviewIntro.whatAreApts.map((li, i) => (
                <li key={i}>{li}</li>
              ))}
            </ul>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="text-blue-500 dark:text-blue-400">{aptOverviewIntro.lifecycleTitle}</CardTitle>
          </CardHeader>
          <CardContent className="grid grid-cols-[auto,1fr] gap-4">
            <img
              src="/images/illustrations/attack-lifecycle-diagram.jpg"
              alt="Attack lifecycle diagram"
              className="h-18 w-18 rounded-md object-cover"
            />
            <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
              {aptOverviewIntro.lifecycle.map((li, i) => (
                <li key={i}>{li}</li>
              ))}
            </ul>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-blue-500 dark:text-blue-400">Tracked Threat Actor Matrix</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="overflow-auto rounded-md border">
            <table className="w-full text-sm">
              <thead className="bg-muted/40 text-left">
                <tr className="border-b">
                  <th className="py-2 px-3">APT Group</th>
                  <th className="py-2 px-3">Affiliation</th>
                  <th className="py-2 px-3">Primary Targets</th>
                  <th className="py-2 px-3">Key Characteristics</th>
                </tr>
              </thead>
              <tbody>
                {aptOverviewIntro.topGroupsTable.map((row) => (
                  <tr key={row.group} className="border-b">
                    <td className="py-2 px-3 font-medium">{row.group}</td>
                    <td className="py-2 px-3 text-muted-foreground">{row.affiliation}</td>
                    <td className="py-2 px-3 text-muted-foreground">{row.targets}</td>
                    <td className="py-2 px-3 text-muted-foreground">{row.characteristics}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-blue-500 dark:text-blue-400">APT Lifecycle Phases</CardTitle>
        </CardHeader>
        <CardContent>
          <ol className="relative mt-2 ml-4 border-s-2 border-blue-200">
            {phases.map((p, idx) => (
              <li key={p.id} className="ms-6 pb-8 last:pb-0 relative">
                <span
                  className="absolute -start-2.5 mt-1.5 h-3 w-3 rounded-full bg-blue-600 ring-2 ring-white"
                  aria-hidden="true"
                />
                <div className="rounded-md border p-4 bg-card">
                  <div className="flex items-start justify-between gap-4">
                    <div>
                      <h4 className="text-base font-semibold text-foreground">{p.name}</h4>
                      <p className="mt-1 text-sm text-muted-foreground">{p.description}</p>
                    </div>
                    <img
                      src={phaseIconMap[p.id] || "/images/phases/reconnaissance.jpg"}
                      alt={`${p.name} icon`}
                      className="h-8 w-8 rounded-sm object-cover opacity-90"
                    />
                  </div>
                  <div className="mt-4">
                    <Link
                      href={`/rules/${p.id}`}
                      className="inline-flex h-9 items-center rounded-md bg-blue-600 px-3 text-xs text-white hover:bg-blue-700"
                    >
                      Get Rules
                    </Link>
                  </div>
                </div>
                {idx < phases.length - 1 && (
                  <span
                    className="absolute left-[-2px] top-[calc(100%-2px)] h-8 w-[2px] bg-blue-200"
                    aria-hidden="true"
                  />
                )}
              </li>
            ))}
          </ol>
        </CardContent>
      </Card>
    </div>
  )
}
