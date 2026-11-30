import yaml from "js-yaml"
import { compileSigmaToElk, type SigmaDocument } from "./sigma-converter"
import type { IntelIndicator, StoredRule } from "./types"

interface GitHubContentItem {
  name: string
  path: string
  download_url: string | null
  type: "file" | "dir"
  sha: string
}

export interface GithubSyncResult {
  repo: string
  branch: string
  directory: string
  fetchedCount: number
  addedRules: StoredRule[]
  updatedRules: StoredRule[]
  errors: string[]
}

export async function fetchAndCompileGithubSigmaRules(options?: {
  repo?: string
  directory?: string
  limit?: number
}): Promise<GithubSyncResult> {
  const repo = options?.repo || process.env.GITHUB_SIGMA_REPO || "SigmaHQ/sigma"
  const directory =
    options?.directory ||
    process.env.GITHUB_SIGMA_DIR ||
    "rules/windows/process_creation"
  const limit = Math.min(options?.limit ?? 8, 20)

  const headers: Record<string, string> = {
    Accept: "application/vnd.github.v3+json",
    "User-Agent": "APT-Sentinel/1.0",
  }
  if (process.env.GITHUB_TOKEN) {
    headers.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`
  }

  const listUrl = `https://api.github.com/repos/${repo}/contents/${directory}`
  const addedRules: StoredRule[] = []
  const errors: string[] = []

  const res = await fetch(listUrl, {
    headers,
    signal: AbortSignal.timeout(12000),
  })

  if (!res.ok) {
    const text = await res.text().catch(() => "")
    throw new Error(`GitHub API error (${res.status}): ${text.slice(0, 200) || res.statusText}`)
  }

  const items = (await res.json()) as GitHubContentItem[]
  const ymlFiles = items
    .filter((i) => i.type === "file" && (i.name.endsWith(".yml") || i.name.endsWith(".yaml")) && i.download_url)
    .slice(0, limit)

  const now = new Date().toISOString()

  await Promise.all(
    ymlFiles.map(async (file) => {
      try {
        const rawRes = await fetch(file.download_url!, {
          headers: { "User-Agent": "APT-Sentinel/1.0" },
          signal: AbortSignal.timeout(10000),
        })
        if (!rawRes.ok) {
          errors.push(`Failed to download ${file.name} (${rawRes.status})`)
          return
        }
        const sigmaYaml = await rawRes.text()
        const doc = yaml.load(sigmaYaml) as SigmaDocument
        const compiled = compileSigmaToElk(sigmaYaml)
        if (!compiled.success || !compiled.output) {
          errors.push(`Skipped ${file.name}: ${compiled.errors.join("; ") || "compilation failed"}`)
          return
        }

        const phaseTag = (doc.tags || []).find((t) =>
          /^attack\.(reconnaissance|initial_access|execution|persistence|privilege_escalation|lateral_movement|discovery|exfiltration|impact)$/i.test(
            t,
          ),
        )
        const mappedPhase = phaseTag
          ? phaseTag
              .replace(/^attack\./i, "")
              .replace(/_/g, "-")
              .replace(/^impact$/, "impact-cleanup")
          : undefined

        addedRules.push({
          id: `sigma-${doc.id || file.sha.slice(0, 12)}`,
          title: doc.title || file.name.replace(/\.ya?ml$/, ""),
          description: doc.description,
          phaseId: mappedPhase as StoredRule["phaseId"],
          format: "sigma",
          elkQuery: compiled.output,
          sigmaYaml,
          source: "github-sigma",
          sourceRef: `${repo}/${file.path}`,
          status: "active",
          level: compiled.level || "medium",
          mitreTechniques: compiled.mitreTechniques,
          confidenceModifier: 0,
          author: doc.author || "SigmaHQ",
          createdAt: now,
          updatedAt: now,
        })
      } catch (err) {
        errors.push(`Error processing ${file.name}: ${err instanceof Error ? err.message : String(err)}`)
      }
    }),
  )

  return {
    repo,
    branch: "master",
    directory,
    fetchedCount: ymlFiles.length,
    addedRules,
    updatedRules: [],
    errors,
  }
}

export interface IntelPullResult {
  indicators: IntelIndicator[]
  sourcesSucceeded: string[]
  errors: string[]
}

export async function pullLiveThreatIntel(): Promise<IntelPullResult> {
  const indicators: IntelIndicator[] = []
  const sourcesSucceeded: string[] = []
  const errors: string[] = []
  const fetchedAt = new Date().toISOString()

  // 1. Official CISA Known Exploited Vulnerabilities (KEV) Catalog
  try {
    const cisaRes = await fetch(
      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
      {
        headers: { "User-Agent": "APT-Sentinel/1.0" },
        signal: AbortSignal.timeout(12000),
      },
    )
    if (!cisaRes.ok) {
      errors.push(`CISA KEV HTTP ${cisaRes.status}`)
    } else {
      const data = (await cisaRes.json()) as {
        vulnerabilities?: Array<{
          cveID: string
          vendorProject: string
          product: string
          vulnerabilityName: string
          shortDescription: string
          dateAdded: string
          knownRansomwareCampaignUse?: string
        }>
      }
      const recent = (data.vulnerabilities || [])
        .sort((a, b) => (b.dateAdded || "").localeCompare(a.dateAdded || ""))
        .slice(0, 8)
      for (const v of recent) {
        indicators.push({
          id: `cisa-${v.cveID}`,
          source: "CISA-KEV",
          type: "cve",
          value: v.cveID,
          title: `${v.vendorProject} ${v.product}: ${v.vulnerabilityName}`,
          description: v.shortDescription,
          severity: v.knownRansomwareCampaignUse === "Known" ? "critical" : "high",
          relatedApts: [],
          publishedAt: v.dateAdded,
          fetchedAt,
        })
      }
      sourcesSucceeded.push("CISA-KEV")
    }
  } catch (err) {
    errors.push(`CISA KEV error: ${err instanceof Error ? err.message : String(err)}`)
  }

  // 2. Abuse.ch Feodo Tracker Botnet C2 IP Blocklist
  try {
    const feodoRes = await fetch(
      "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
      {
        headers: { "User-Agent": "APT-Sentinel/1.0" },
        signal: AbortSignal.timeout(12000),
      },
    )
    if (!feodoRes.ok) {
      errors.push(`FeodoTracker HTTP ${feodoRes.status}`)
    } else {
      const list = (await feodoRes.json()) as Array<{
        ip_address: string
        port?: number
        status?: string
        malware?: string
        first_seen?: string
        country?: string
      }>
      for (const entry of (Array.isArray(list) ? list : []).slice(0, 8)) {
        indicators.push({
          id: `feodo-${entry.ip_address}`,
          source: "FeodoTracker",
          type: "ip",
          value: entry.ip_address,
          title: `${entry.malware || "Botnet"} C2 (${entry.ip_address}:${entry.port || "*"})`,
          description: `Active C2 IP reported by Abuse.ch Feodo Tracker (status: ${entry.status || "online"}, country: ${entry.country || "N/A"})`,
          severity: "high",
          relatedApts: [],
          publishedAt: entry.first_seen,
          fetchedAt,
        })
      }
      sourcesSucceeded.push("FeodoTracker")
    }
  } catch (err) {
    errors.push(`FeodoTracker error: ${err instanceof Error ? err.message : String(err)}`)
  }

  // 3. Optional AlienVault OTX Pulses if OTX_API_KEY is configured
  if (process.env.OTX_API_KEY) {
    try {
      const otxRes = await fetch(
        "https://otx.alienvault.com/api/v1/pulses/subscribed?limit=5",
        {
          headers: {
            "X-OTX-API-KEY": process.env.OTX_API_KEY,
            "User-Agent": "APT-Sentinel/1.0",
          },
          signal: AbortSignal.timeout(10000),
        },
      )
      if (!otxRes.ok) {
        errors.push(`OTX HTTP ${otxRes.status}`)
      } else {
        const otxJson = (await otxRes.json()) as {
          results?: Array<{
            id: string
            name: string
            description: string
            created: string
            indicators?: Array<{ type: string; indicator: string }>
          }>
        }
        for (const pulse of otxJson.results || []) {
          const firstIoc = pulse.indicators?.[0]
          if (!firstIoc) continue
          indicators.push({
            id: `otx-${pulse.id}-${firstIoc.indicator}`,
            source: "OTX",
            type: firstIoc.type.toLowerCase().includes("domain")
              ? "domain"
              : firstIoc.type.toLowerCase().includes("ip")
                ? "ip"
                : "hash",
            value: firstIoc.indicator,
            title: pulse.name,
            description: pulse.description || "Subscribed AlienVault OTX pulse indicator",
            severity: "high",
            relatedApts: [],
            publishedAt: pulse.created,
            fetchedAt,
          })
        }
        sourcesSucceeded.push("OTX")
      }
    } catch (err) {
      errors.push(`OTX error: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  return { indicators, sourcesSucceeded, errors }
}
