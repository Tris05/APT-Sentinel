import { aptFromText, type AptId } from "./data"
import { attributionFromTags, compileSigmaToElk, parseSigmaDocument } from "./sigma-converter"
import { FEEDS, isFeedOn, type FeedChoices } from "./feed-catalog"
import { OPEN_FEEDS, type FeedPull } from "./open-feeds"
import type { Blocklist } from "./blocklists"
import type { IntelIndicator, IntelSource, StoredRule } from "./types"

const USER_AGENT = "APT-Sentinel/1.0"

interface GitTreeItem {
  path: string
  type: "blob" | "tree"
  sha: string
}

export interface GithubSyncOptions {
  repo: string
  directory: string
  /** Maximum number of new or changed files to download. */
  limit: number
  /** Blob SHAs already handled, keyed by `owner/repo/path`. */
  known: Map<string, string>
}

export interface GithubSyncResult {
  repo: string
  directory: string
  totalFiles: number
  fetchedCount: number
  /** New or changed files left for the next run. */
  remaining: number
  rules: StoredRule[]
  /** Files that cannot be compiled, so they are not retried until they change. */
  skipped: Array<{ sourceRef: string; sha: string; reason: string }>
  /** Temporary failures, which will be retried. */
  errors: string[]
}

export class FeedInputError extends Error {}

function githubHeaders(accept: string): Record<string, string> {
  return {
    Accept: accept,
    "User-Agent": USER_AGENT,
    ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
  }
}

export function validateGithubSource(repo: string, directory: string): { repo: string; directory: string } {
  const cleanRepo = repo.trim().replace(/^https:\/\/github\.com\//i, "").replace(/(\.git)?\/*$/, "")
  const cleanDirectory = directory.trim().replace(/^\/+|\/+$/g, "")
  if (!/^[\w.-]+\/[\w.-]+$/.test(cleanRepo) || /(^|\/)\.{1,2}($|\/)/.test(cleanRepo)) {
    throw new FeedInputError('Repository must look like "owner/name".')
  }
  if (!/^[\w./ -]*$/.test(cleanDirectory) || cleanDirectory.split("/").includes("..")) {
    throw new FeedInputError("Rules directory is not a valid path.")
  }
  return { repo: cleanRepo, directory: cleanDirectory }
}

const encodePath = (path: string) => path.split("/").map(encodeURIComponent).join("/")

export async function fetchAndCompileGithubSigmaRules(options: GithubSyncOptions): Promise<GithubSyncResult> {
  const { repo, directory } = validateGithubSource(options.repo, options.directory)
  const limit = Math.max(1, Math.min(Math.floor(options.limit) || 1, 100))

  // The trees API lists a whole directory. The contents API stops at 1,000
  // files, which cuts off SigmaHQ's process_creation folder.
  const tree = `HEAD${directory ? `:${encodePath(directory)}` : ""}`
  const res = await fetch(`https://api.github.com/repos/${repo}/git/trees/${tree}?recursive=1`, {
    headers: githubHeaders("application/vnd.github+json"),
    signal: AbortSignal.timeout(20000),
  })
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { message?: string }
    if (res.status === 404) throw new Error(`GitHub could not find "${directory || "/"}" in ${repo}.`)
    if (res.status === 403 || res.status === 429) {
      throw new Error("GitHub's rate limit was reached. Set GITHUB_TOKEN to raise it, or try again later.")
    }
    throw new Error(`GitHub API error (${res.status}): ${body.message || res.statusText}`)
  }

  const { tree: items = [] } = (await res.json()) as { tree?: GitTreeItem[] }
  const files = items
    .filter((item) => item.type === "blob" && /\.ya?ml$/i.test(item.path))
    .map((item) => {
      const path = directory ? `${directory}/${item.path}` : item.path
      return { path, sha: item.sha, sourceRef: `${repo}/${path}` }
    })
  const pending = files.filter((file) => options.known.get(file.sourceRef) !== file.sha)
  const batch = pending.slice(0, limit)

  const now = new Date().toISOString()
  const rules: StoredRule[] = []
  const skipped: GithubSyncResult["skipped"] = []
  const errors: string[] = []

  await Promise.all(
    batch.map(async (file) => {
      let sigmaYaml: string
      try {
        const raw = await fetch(`https://raw.githubusercontent.com/${repo}/HEAD/${encodePath(file.path)}`, {
          headers: githubHeaders("text/plain"),
          signal: AbortSignal.timeout(15000),
        })
        if (!raw.ok) throw new Error(`HTTP ${raw.status}`)
        sigmaYaml = await raw.text()
      } catch (err) {
        errors.push(`Failed to download ${file.path}: ${err instanceof Error ? err.message : String(err)}`)
        return
      }

      const compiled = compileSigmaToElk(sigmaYaml)
      if (!compiled.success) {
        skipped.push({ sourceRef: file.sourceRef, sha: file.sha, reason: compiled.errors.join(" ") })
        return
      }
      const doc = parseSigmaDocument(sigmaYaml)
      if (doc.status === "deprecated" || doc.status === "unsupported") {
        skipped.push({ sourceRef: file.sourceRef, sha: file.sha, reason: `Rule is marked ${doc.status} upstream.` })
        return
      }
      rules.push({
        id: `sigma-${doc.id || file.sha.slice(0, 12)}`,
        title: doc.title || file.path.split("/").pop()!.replace(/\.ya?ml$/i, ""),
        description: doc.description,
        ...attributionFromTags(doc.tags),
        format: "sigma",
        elkQuery: compiled.output,
        sigmaYaml,
        source: "github-sigma",
        sourceRef: file.sourceRef,
        sourceSha: file.sha,
        status: "active",
        level: compiled.level || "medium",
        mitreTechniques: compiled.mitreTechniques,
        confidenceModifier: 0,
        author: doc.author || repo,
        createdAt: now,
        updatedAt: now,
      })
    }),
  )

  return {
    repo,
    directory,
    totalFiles: files.length,
    fetchedCount: batch.length,
    remaining: pending.length - batch.length,
    rules,
    skipped,
    errors,
  }
}

export interface IntelPullResult {
  indicators: IntelIndicator[]
  blocklists: Blocklist[]
  sourcesSucceeded: IntelSource[]
  /** Feeds that answered but have nothing new, so what is stored stays. */
  unchanged: IntelSource[]
  versions: Partial<Record<IntelSource, string>>
  errors: string[]
}

const KEV_LIMIT = 100
const OTX_INDICATORS_PER_PULSE = 50

async function fetchJson<T>(url: string, headers: Record<string, string> = {}): Promise<T> {
  const res = await fetch(url, {
    headers: { "User-Agent": USER_AGENT, ...headers },
    signal: AbortSignal.timeout(15000),
  })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return (await res.json()) as T
}

async function pullCisaKev(fetchedAt: string): Promise<IntelIndicator[]> {
  const data = await fetchJson<{
    vulnerabilities?: Array<{
      cveID: string
      vendorProject: string
      product: string
      vulnerabilityName: string
      shortDescription: string
      dateAdded: string
      knownRansomwareCampaignUse?: string
    }>
  }>("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
  return (data.vulnerabilities || [])
    .sort((a, b) => (b.dateAdded || "").localeCompare(a.dateAdded || ""))
    .slice(0, KEV_LIMIT)
    .map((v) => ({
      id: `cisa-${v.cveID}`,
      source: "CISA-KEV",
      type: "cve",
      value: v.cveID,
      title: `${v.vendorProject} ${v.product}: ${v.vulnerabilityName}`,
      description: v.shortDescription,
      severity: v.knownRansomwareCampaignUse === "Known" ? "critical" : "high",
      relatedApts: aptFromText(v.shortDescription),
      publishedAt: v.dateAdded,
      fetchedAt,
    }))
}

async function pullFeodoTracker(fetchedAt: string): Promise<IntelIndicator[]> {
  const list = await fetchJson<
    Array<{ ip_address: string; port?: number; status?: string; malware?: string; first_seen?: string; country?: string }>
  >("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
  return (Array.isArray(list) ? list : []).map((entry) => ({
    id: `feodo-${entry.ip_address}`,
    source: "FeodoTracker",
    type: "ip",
    value: entry.ip_address,
    title: `${entry.malware || "Botnet"} C2 (${entry.ip_address}:${entry.port || "*"})`,
    description: `C2 IP reported by Abuse.ch Feodo Tracker (status: ${entry.status || "unknown"}, country: ${entry.country || "N/A"})`,
    severity: entry.status === "online" ? "high" : "medium",
    relatedApts: [],
    publishedAt: entry.first_seen,
    fetchedAt,
  }))
}

function otxIndicatorType(type: string): IntelIndicator["type"] | null {
  if (/^ipv[46]$/i.test(type)) return "ip"
  if (/^(domain|hostname)$/i.test(type)) return "domain"
  if (/^ur[il]$/i.test(type)) return "url"
  if (/^filehash-/i.test(type)) return "hash"
  if (/^cve$/i.test(type)) return "cve"
  return null
}

async function pullOtx(apiKey: string, fetchedAt: string): Promise<IntelIndicator[]> {
  const data = await fetchJson<{
    results?: Array<{
      id: string
      name: string
      description?: string
      adversary?: string
      created?: string
      indicators?: Array<{ type: string; indicator: string }>
    }>
  }>("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=10", { "X-OTX-API-KEY": apiKey })

  return (data.results || []).flatMap((pulse) => {
    const relatedApts: AptId[] = aptFromText(`${pulse.adversary || ""} ${pulse.name}`)
    return (pulse.indicators || []).slice(0, OTX_INDICATORS_PER_PULSE).flatMap((ioc): IntelIndicator[] => {
      const type = otxIndicatorType(ioc.type)
      if (!type) return []
      return [
        {
          id: `otx-${pulse.id}-${ioc.indicator}`,
          source: "OTX",
          type,
          value: ioc.indicator,
          title: pulse.name,
          description: pulse.description || "Subscribed AlienVault OTX pulse indicator",
          severity: "high",
          relatedApts,
          publishedAt: pulse.created,
          fetchedAt,
        },
      ]
    })
  })
}

function pullFeed(source: IntelSource, fetchedAt: string, version?: string): Promise<FeedPull> {
  if (source === "CISA-KEV") return pullCisaKev(fetchedAt).then((indicators) => ({ indicators }))
  if (source === "FeodoTracker") return pullFeodoTracker(fetchedAt).then((indicators) => ({ indicators }))
  if (source === "OTX") {
    return pullOtx(process.env.OTX_API_KEY || "", fetchedAt).then((indicators) => ({ indicators }))
  }
  return OPEN_FEEDS[source]!(fetchedAt, version)
}

export async function pullLiveThreatIntel(
  choices?: FeedChoices,
  versions: Partial<Record<IntelSource, string>> = {},
): Promise<IntelPullResult> {
  const fetchedAt = new Date().toISOString()
  const wanted = FEEDS.filter((feed) => isFeedOn(choices, feed) && (!feed.requires || process.env[feed.requires]))
  const settled = await Promise.allSettled(wanted.map((feed) => pullFeed(feed.id, fetchedAt, versions[feed.id])))

  const result: IntelPullResult = {
    indicators: [],
    blocklists: [],
    sourcesSucceeded: [],
    unchanged: [],
    versions: {},
    errors: [],
  }
  settled.forEach((outcome, i) => {
    const { id, label } = wanted[i]
    if (outcome.status === "rejected") {
      const { reason } = outcome
      result.errors.push(`${label}: ${reason instanceof Error ? reason.message : String(reason)}`)
      return
    }
    const pull = outcome.value
    result.sourcesSucceeded.push(id)
    if (pull.unchanged) result.unchanged.push(id)
    if (pull.version) result.versions[id] = pull.version
    if (pull.indicators) result.indicators.push(...pull.indicators)
    if (pull.blocklist) result.blocklists.push(pull.blocklist)
  })
  return result
}
