import Link from "next/link"
import Image from "next/image"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { siteBrand, landingCopy, phases } from "@/lib/data"

export default function HomePage() {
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
    <main className="min-h-dvh bg-background text-foreground">
      {/* Top navigation */}
      <header className="border-b border-border/60">
        <div className="mx-auto max-w-7xl px-6 py-5 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-md bg-primary/20">
              <span className="h-3 w-3 rounded-sm bg-primary" aria-hidden />
              <span className="sr-only">APT Sentinel</span>
            </span>
            <h1 className="text-lg md:text-xl font-semibold tracking-tight text-balance">APT Sentinel</h1>
          </div>
          <nav className="flex items-center gap-4">
            <Link href="/dashboard" className="text-sm text-muted-foreground hover:text-foreground">
              Dashboard
            </Link>
            <Link href="/login" className="text-sm text-muted-foreground hover:text-foreground">
              Analyst Login
            </Link>
            <a href="#learn-more" className="text-sm text-muted-foreground hover:text-foreground">
              Learn More
            </a>
          </nav>
        </div>
      </header>

      {/* Hero */}
      <section className="relative overflow-hidden min-h-screen">
        <Image
          src="/images/hero-cyber.jpg"
          alt="Abstract cybersecurity network grid background"
          fill
          priority
          sizes="100vw"
          className="object-cover opacity-30"
        />
        <div className="relative min-h-screen flex items-center">
          <div className="mx-auto max-w-7xl px-6 py-20 md:py-28">
            <div className="max-w-3xl">
              <p className="text-sm text-muted-foreground">Cyber Threat Intelligence</p>
              <h2 className="mt-3 text-4xl md:text-6xl font-semibold text-balance">
                {siteBrand.title.replace(" – ", " — ")}
              </h2>
              <p className="mt-4 text-lg text-pretty text-muted-foreground">{siteBrand.tagline}</p>
              <div className="mt-8 flex flex-wrap items-center gap-3">
                <Link
                  href="/login"
                  className="inline-flex h-11 items-center rounded-md bg-primary px-5 text-primary-foreground"
                >
                  Launch Analyst Dashboard
                </Link>
                <a
                  href="#learn-more"
                  className="inline-flex h-11 items-center rounded-md border px-5 text-foreground hover:bg-secondary"
                >
                  Explore the Platform
                </a>
                <a
                  href="https://7db7064c4c614f899901378eb377db34.us-central1.gcp.cloud.es.io/app/r/s/8MNsg"
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex h-11 items-center rounded-md border px-5 text-foreground hover:bg-secondary"
                >
                  Go to ELK Dashboard
                </a>
              </div>
              <p className="mt-6 text-sm text-muted-foreground">
                Full-stack threat detection console with Sigma-to-ELK compilation, telemetry evaluation, clause-aware RAG alert summaries, and live threat intelligence feeds.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* Credibility/Logos */}
      <section className="border-y border-border/60 bg-secondary/40">
        <div className="mx-auto max-w-7xl px-6 py-8">
          <p className="text-xs uppercase tracking-wider text-muted-foreground">Integrated signals & frameworks</p>
          <div className="mt-4 grid grid-cols-2 md:grid-cols-6 gap-6 items-center opacity-80">
            <img src="/mitre-att-ck-logo.jpg" alt="MITRE ATT&CK" />
            <img src="/elastic-security-logo.jpg" alt="Elastic Security" />
            <img src="/sigma-rules-logo.jpg" alt="Sigma rules" />
            <img src="/cisa-advisories-logo.jpg" alt="CISA advisories" />
            <img src="/osint-feeds-logo.jpg" alt="OSINT feeds" />
            <img src="/edr-telemetry-logo.jpg" alt="EDR telemetry" />
          </div>
        </div>
      </section>

      {/* Features */}
      <section id="learn-more" className="mx-auto max-w-7xl px-6 py-16">
        <div className="grid md:grid-cols-3 gap-6">
          <Card className="bg-card/70 h-full flex flex-col">
            <CardHeader>
              <CardTitle>Detect</CardTitle>
              <CardDescription>Exact ELK KQL/EQL and Sigma rules mapped to lifecycle phases and APT groups.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 flex-1 flex flex-col">
              <img src="/images/image1.jpg" alt="Query snippet" className="w-full h-48 object-cover rounded-md border" />
              <p className="text-sm text-muted-foreground flex-1">{landingCopy.about}</p>
            </CardContent>
          </Card>

          <Card className="bg-card/70 h-full flex flex-col">
            <CardHeader>
              <CardTitle>Analyze</CardTitle>
              <CardDescription>
                Telemetry evaluation, IOC correlation, and clause-aware RAG alert explanations.
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 flex-1 flex flex-col">
              <img src="/images/image2.jpg" alt="Timeline graph" className="w-full h-48 object-cover rounded-md border" />
              <p className="text-sm text-muted-foreground flex-1">{landingCopy.tech}</p>
            </CardContent>
          </Card>

          <Card className="bg-card/70 h-full flex flex-col">
            <CardHeader>
              <CardTitle>Respond</CardTitle>
              <CardDescription>Practical mitigation, alert triage, and IR checklists per APT group.</CardDescription>
            </CardHeader>
            <CardContent className="space-y-3 flex-1 flex flex-col">
              <img src="/images/image3.jpg" alt="Checklist" className="w-full h-48 object-cover rounded-md border" />
              <p className="text-sm text-muted-foreground flex-1">{landingCopy.respond}</p>
            </CardContent>
          </Card>
        </div>

        {/* Highlight: Phases preview */}
        <div id="phases" className="mt-12">
          <h3 className="text-xl font-semibold">APT Lifecycle Preview</h3>
          <p className="text-sm text-muted-foreground mt-2">Jump directly to the detection rules for each phase.</p>
          <div className="mt-6 grid md:grid-cols-3 gap-4">
            {phases.slice(0, 6).map((p) => (
              <Link
                key={p.id}
                href={`/rules/${p.id}`}
                className="group rounded-lg border bg-card/60 p-4 hover:bg-card transition-colors"
              >
                <div className="flex items-start justify-between gap-4">
                  <div>
                    <h4 className="font-medium">{p.name}</h4>
                    <p className="text-sm text-muted-foreground mt-1">{p.description}</p>
                  </div>
                  <img
                    src={phaseIconMap[p.id] || "/images/phases/reconnaissance.jpg"}
                    alt={`${p.name} icon`}
                    className="h-8 w-8 rounded-sm object-cover opacity-80"
                  />
                </div>
                <span className="mt-4 inline-flex h-8 items-center rounded-md bg-primary/15 px-3 text-xs text-primary group-hover:bg-primary/25">
                  Get Rules
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>

      {/* Footer */}
      <footer className="border-t border-border/60">
        <div className="mx-auto max-w-7xl px-6 py-8 text-sm text-muted-foreground">
          © {new Date().getFullYear()} APT Sentinel — Automated Threat Detection & Response Platform.
        </div>
      </footer>
    </main>
  )
}
