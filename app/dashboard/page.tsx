"use client"

import { useEffect, useMemo, useState } from "react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { aptRules, dataSources } from "@/lib/data"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { IntroTab } from "@/components/dashboard/intro-tab"
import { MonitoringDashboardTab } from "@/components/dashboard/monitoring-tab"
import { AutoRuleUpdateTab } from "@/components/dashboard/auto-rule-tab"

type TabKey = "intro" | "apts" | "sources" | "monitor" | "auto"

export default function DashboardPage() {
  const [tab, setTab] = useState<TabKey>("intro")
  const [user, setUser] = useState<{ email: string; name: string; role: string } | null>(null)
  const router = useRouter()

  useEffect(() => {
    fetch("/api/auth/me", { cache: "no-store" })
      .then(async (res) => {
        if (!res.ok) {
          router.replace("/login?next=/dashboard")
          return
        }
        const data = (await res.json()) as { user: { email: string; name: string; role: string } }
        setUser(data.user)
      })
      .catch(() => {})
  }, [router])

  async function handleLogout() {
    await fetch("/api/auth/logout", { method: "POST" })
    router.push("/login")
    router.refresh()
  }

  const tabs = useMemo(
    () => [
      { key: "intro", label: "Introduction" },
      { key: "apts", label: "Top APT Attacks" },
      { key: "sources", label: "Data Sources" },
      { key: "monitor", label: "Monitoring Dashboard" },
      { key: "auto", label: "Auto Rule Update" },
    ],
    [],
  )

  return (
    <main className="min-h-dvh bg-background text-foreground">
      <header className="sticky top-0 z-50 border-b border-border/40 bg-blue-700 text-white backdrop-blur supports-[backdrop-filter]:bg-blue-700/95">
        <div className="mx-auto max-w-6xl px-6 py-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <img src="/apt-sentinel-logo.jpg" alt="APT Sentinel" className="h-8 w-8 rounded-sm" />
            <Link
              href="/"
              aria-label="Back to home"
              className="inline-flex h-8 items-center rounded-md px-3 text-xs bg-white/10 hover:bg-white/20 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white"
            >
              {"← Home"}
            </Link>
            <div className="flex flex-col">
              <h1 className="text-lg md:text-xl font-semibold tracking-tight">APT Sentinel</h1>
              <span className="text-[11px] md:text-xs text-white/80">Threat Detection & Response Console</span>
            </div>
          </div>

          <nav className="flex items-center overflow-x-auto" role="tablist" aria-label="Dashboard sections">
            <div className="flex items-center gap-1 rounded-full bg-white/10 p-1">
              {tabs.map((t) => (
                <button
                  key={t.key}
                  onClick={() => setTab(t.key as TabKey)}
                  role="tab"
                  aria-selected={tab === t.key}
                  className={`px-3 py-1.5 text-xs md:text-sm whitespace-nowrap rounded-full transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-white ${
                    tab === t.key ? "bg-white text-blue-700" : "text-white/85 hover:text-white"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>
          </nav>

          <div className="flex items-center gap-2 text-xs">
            {user && (
              <span className="hidden sm:inline text-white/85">
                {user.name} ({user.role})
              </span>
            )}
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex h-8 items-center rounded-md bg-white/15 px-3 hover:bg-white/25"
            >
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <section className="mx-auto max-w-6xl px-6 py-8">
        <div className="mb-6">
          <h2 className="text-balance text-xl md:text-2xl font-semibold">
            {tab === "intro" && "Introduction"}
            {tab === "apts" && "Top APT Attacks"}
            {tab === "sources" && "Data Sources"}
            {tab === "monitor" && "Monitoring Dashboard"}
            {tab === "auto" && "Auto Rule Update"}
          </h2>
          <p className="text-sm text-muted-foreground mt-1">
            {tab === "intro" && "Understand APT lifecycle and how rules map to phases."}
            {tab === "apts" && "Jump into curated rule packs for prevalent APT groups."}
            {tab === "sources" && "Review required telemetry and MITRE DS coverage."}
            {tab === "monitor" && "Ingest telemetry, inspect RAG citations, triage alerts, and query Elastic."}
            {tab === "auto" && "Sync live GitHub Sigma rules, pull threat intel feeds, compile queries, and tune rules."}
          </p>
        </div>

        {tab === "intro" && <IntroTab />}
        {tab === "apts" && <TopAptsTab />}
        {tab === "sources" && <DataSourcesTab />}
        {tab === "monitor" && <MonitoringDashboardTab />}
        {tab === "auto" && <AutoRuleUpdateTab />}
      </section>
    </main>
  )
}

function TopAptsTab() {
  const cards = [
    { id: "apt29", title: aptRules.apt29.name, img: "/images/apt-logos/apt29.jpg" },
    { id: "apt28", title: aptRules.apt28.name, img: "/images/apt-logos/apt28.jpg" },
    { id: "apt10", title: aptRules.apt10.name, img: "/images/apt-logos/apt10.jpg" },
    { id: "volt-typhoon", title: aptRules["volt-typhoon"].name, img: "/images/apt-logos/volt-typhoon.jpg" },
    { id: "oilrig", title: aptRules.oilrig.name, img: "/images/apt-logos/oilrig.jpg" },
  ] as const

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">Jump into curated rule packs for prevalent APT groups.</p>
      <div className="grid md:grid-cols-3 gap-6">
        {cards.map((c) => (
          <Card
            key={c.id}
            className="border border-blue-100/60 hover:border-blue-200 shadow-sm transition-colors"
          >
            <CardHeader className="pb-2">
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-center gap-2">
                  <img
                    src={c.img || "/placeholder.svg?height=28&width=28&query=apt%20logo"}
                    alt={`${c.title} mark`}
                    className="h-7 w-7 rounded-sm object-cover ring-1 ring-blue-200"
                  />
                  <CardTitle className="text-base text-foreground">{c.title}</CardTitle>
                </div>
              </div>
            </CardHeader>
            <CardContent className="mt-1 flex items-center gap-3">
              <Link
                href={`/rules/${c.id}`}
                className="inline-flex h-9 items-center rounded-md bg-blue-600 px-3 text-xs text-white hover:bg-blue-700"
              >
                Get Rules
              </Link>
              <Link
                href={`/mitigation/${c.id}`}
                className="inline-flex h-9 items-center rounded-md border border-input px-3 text-xs text-foreground hover:bg-accent hover:text-accent-foreground"
              >
                Get Mitigation & IR
              </Link>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  )
}

function DataSourcesTab() {
  return (
    <div className="space-y-8">
      <div className="grid md:grid-cols-2 gap-6">
        {dataSources.byCategory.map((cat, i) => (
          <Card key={i}>
            <CardHeader className="pb-2">
              <CardTitle className="text-base">{cat.title}</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="list-disc pl-5 text-sm text-muted-foreground space-y-1">
                {cat.items.map((it, j) => (
                  <li key={j}>{it}</li>
                ))}
              </ul>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader className="pb-2">
          <CardTitle className="text-base">APT Group-Specific Data Requirements</CardTitle>
        </CardHeader>
        <CardContent>
          <div className="mt-1 overflow-auto rounded-md border">
            <table className="w-full text-sm">
              <thead className="text-left bg-muted/40">
                <tr className="border-b">
                  <th className="py-2 pr-4 px-3">APT Group</th>
                  <th className="py-2 pr-4 px-3">Critical Data Sources (MITRE DS IDs)</th>
                  <th className="py-2 px-3">Key Log Types</th>
                </tr>
              </thead>
              <tbody>
                {dataSources.aptSpecific.map((row, idx) => (
                  <tr key={idx} className="border-b">
                    <td className="py-2 px-3">{row.apt}</td>
                    <td className="py-2 px-3">{row.ds.join(", ")}</td>
                    <td className="py-2 px-3">{row.keyLogs}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
