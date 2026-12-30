"use client"

import { Suspense, useCallback, useEffect, useState } from "react"
import Link from "next/link"
import { useRouter, useSearchParams } from "next/navigation"
import { aptRules, dataSources, type AptId } from "@/lib/data"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { IntroTab } from "@/components/dashboard/intro-tab"
import { MonitoringDashboardTab } from "@/components/dashboard/monitoring-tab"
import { AutoRuleUpdateTab } from "@/components/dashboard/auto-rule-tab"
import { EventLogsTab } from "@/components/dashboard/event-logs-tab"
import { NotificationBell } from "@/components/dashboard/notification-bell"
import { AccountTab } from "@/components/dashboard/account-tab"
import { api, type ClientUser } from "@/lib/client-api"

const TABS = {
  intro: { label: "Introduction", summary: "Understand the APT lifecycle and how rules map to its phases." },
  monitor: {
    label: "Monitoring Dashboard",
    summary: "Ingest telemetry, inspect the evidence behind each alert, triage, and search Elasticsearch.",
  },
  events: { label: "Event Logs", summary: "Collect logs from your Windows computers and search everything received." },
  apts: { label: "Top APT Attacks", summary: "Curated rule packs and response guidance for prevalent APT groups." },
  sources: { label: "Data Sources", summary: "The telemetry each detection needs, with MITRE data source IDs." },
  auto: {
    label: "Auto Rule Update",
    summary: "Sync Sigma rules from GitHub, pull threat intelligence, convert queries, and tune rules.",
  },
  account: { label: "Account", summary: "Your password, and who can use this console." },
} as const

type TabKey = keyof typeof TABS

function Dashboard() {
  const router = useRouter()
  const requested = useSearchParams().get("tab")
  const tab: TabKey = requested && Object.hasOwn(TABS, requested) ? (requested as TabKey) : "intro"
  const [user, setUser] = useState<ClientUser | null>(null)

  const loadUser = useCallback(async () => {
    const { data } = await api<{ user: ClientUser }>("/api/auth/me")
    if (data) setUser(data.user)
  }, [])

  useEffect(() => {
    void loadUser()
  }, [loadUser])

  const openTab = (key: TabKey) => router.push(`/dashboard?tab=${key}`, { scroll: false })

  async function handleLogout() {
    await api("/api/auth/logout", { method: "POST" })
    window.location.assign("/login")
  }

  return (
    <main className="min-h-dvh bg-background text-foreground">
      <header className="sticky top-0 z-50 border-b border-border bg-background/90 text-foreground backdrop-blur supports-[backdrop-filter]:bg-background/80">
        <div className="mx-auto w-full px-6 py-4 flex flex-wrap items-center justify-between gap-3 xl:px-10">
          <div className="flex items-center gap-3">
            <span aria-hidden className="h-7 w-[3px] bg-primary" />
            <Link
              href="/"
              aria-label="Back to home"
              className="inline-flex h-8 items-center rounded-md px-3 text-xs border border-border hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary"
            >
              {"← Home"}
            </Link>
            <div className="flex flex-col">
              <h1 className="text-lg md:text-xl font-semibold tracking-tight">APT Sentinel</h1>
              <span className="text-[11px] md:text-xs text-muted-foreground">Threat detection and response</span>
            </div>
          </div>

          <nav className="flex items-center overflow-x-auto" role="tablist" aria-label="Dashboard sections">
            <div className="flex items-center gap-1 rounded-md border border-border bg-card p-1">
              {(Object.keys(TABS) as TabKey[]).map((key) => (
                <button
                  key={key}
                  onClick={() => openTab(key)}
                  role="tab"
                  aria-selected={tab === key}
                  className={`px-3 py-1.5 text-xs md:text-sm whitespace-nowrap rounded-sm transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring ${tab === key ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:text-foreground"
                    }`}
                >
                  {TABS[key].label}
                </button>
              ))}
            </div>
          </nav>

          <div className="ml-auto flex items-center gap-2 text-xs">
            {user && (
              <span className="hidden sm:inline text-muted-foreground">
                {user.name} ({user.role})
              </span>
            )}
            <NotificationBell onOpen={() => openTab("monitor")} />
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex h-8 items-center rounded-md border border-border px-3 hover:bg-secondary"
            >
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <section key={tab} className="mx-auto w-full px-6 py-8 xl:px-10 2xl:px-14 animate-rise">
        <div className="mb-6">
          <h2 className="text-balance text-xl md:text-2xl font-semibold">
            {TABS[tab].label}
          </h2>
          <p className="text-sm text-muted-foreground mt-1">
            {TABS[tab].summary}
          </p>
        </div>

        {user?.usesDefaultPassword && tab !== "account" && (
          <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 text-sm text-amber-200">
            This account still has its default password, which is public.
            <button type="button" onClick={() => openTab("account")} className="underline underline-offset-4">
              Change password
            </button>
          </div>
        )}

        {tab === "intro" && <IntroTab />}
        {tab === "apts" && <TopAptsTab />}
        {tab === "sources" && <DataSourcesTab />}
        {tab === "monitor" && <MonitoringDashboardTab user={user} />}
        {tab === "events" && <EventLogsTab user={user} />}
        {tab === "auto" && <AutoRuleUpdateTab user={user} />}
        {tab === "account" && <AccountTab user={user} onChanged={loadUser} />}
      </section>
    </main>
  )
}

function TopAptsTab() {
  const cards = (Object.keys(aptRules) as AptId[]).map((id) => ({ id, ...aptRules[id] }))

  return (
    <div className="space-y-4">
      <div className="grid md:grid-cols-3 gap-6">
        {cards.map((c) => (
          <Card
            key={c.id}
            className="lift border-border hover:border-primary/50"
          >
            <CardHeader className="pb-2">
              <div className="flex items-start justify-between gap-4">
                <div className="flex items-center gap-2">
                  <span className="h-2 w-2 rounded-full bg-primary" aria-hidden />
                  <CardTitle className="text-base text-foreground">{c.name}</CardTitle>
                </div>
              </div>
            </CardHeader>
            <CardContent className="space-y-4">
              <ul className="list-disc space-y-1 pl-5 text-sm text-muted-foreground">
                {c.overview.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
              <div className="flex items-center gap-3">
              <Link
                href={`/rules/${c.id}`}
                className="inline-flex h-9 items-center rounded-md bg-primary px-3 text-xs text-primary-foreground hover:opacity-90"
              >
                Get Rules
              </Link>
              <Link
                href={`/mitigation/${c.id}`}
                className="inline-flex h-9 items-center rounded-md border border-input px-3 text-xs text-foreground hover:bg-accent hover:text-accent-foreground"
              >
                Get Mitigation & IR
              </Link>
              </div>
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

export default function DashboardPage() {
  return (
    <Suspense fallback={null}>
      <Dashboard />
    </Suspense>
  )
}
