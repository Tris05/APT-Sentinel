import type { Blocklist } from "./blocklists"
import { aptFromText } from "./data"
import { isPrivateIp } from "./eql"
import type { IntelIndicator, IntelSource } from "./types"

/** Free feeds that need no account. */

export interface FeedPull {
  indicators?: IntelIndicator[]
  blocklist?: Blocklist
  version?: string
  /** The feed has not changed since the last pull, so what is stored stays. */
  unchanged?: boolean
}

const USER_AGENT = "APT-Sentinel/1.0"
const CIRCL_BASE = "https://www.circl.lu/doc/misp/feed-osint"
const DAY_MS = 24 * 60 * 60 * 1000

const CIRCL_RECENT_REPORTS = 40
const CIRCL_INDICATORS_PER_REPORT = 60
const CIRCL_MAX_INDICATORS = 4000
const MALTRAIL_REPORTS = 7
const MALTRAIL_MAX_DOMAINS = 60_000
const MAX_LIST_ENTRIES = 50_000

/** Too widely used to be evidence of anything, even when a report mentions them. */
const COMMON_VALUES = new Set([
  "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9",
  "google.com", "www.google.com", "microsoft.com", "www.microsoft.com", "windowsupdate.com", "github.com",
  "api.github.com", "raw.githubusercontent.com", "gist.github.com", "pastebin.com", "dropbox.com", "www.dropbox.com",
  "drive.google.com", "docs.google.com", "onedrive.live.com", "1drv.ms", "bit.ly", "t.co", "tinyurl.com", "t.me",
  "telegram.org", "api.telegram.org", "discord.com", "cdn.discordapp.com", "facebook.com", "www.facebook.com",
  "twitter.com", "x.com", "youtube.com", "www.youtube.com", "amazonaws.com", "cloudfront.net", "ipinfo.io",
  "api.ipify.org", "ip-api.com", "checkip.amazonaws.com", "icanhazip.com", "example.com",
])

async function get(url: string, timeoutMs = 20_000): Promise<Response> {
  const res = await fetch(url, { headers: { "User-Agent": USER_AGENT }, signal: AbortSignal.timeout(timeoutMs) })
  if (!res.ok) throw new Error(`HTTP ${res.status}`)
  return res
}

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)$/
const DOMAIN = /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/

/** Returns the value in a form that can be matched, or null when it is unusable. */
export function cleanIndicator(type: IntelIndicator["type"], raw: string): string | null {
  const value = raw.trim()
  if (type === "url") return /^https?:\/\/[^\s/]+/i.test(value) && value.length <= 2000 ? value : null
  if (type === "cve") return /^CVE-\d{4}-\d{4,}$/i.test(value) ? value.toUpperCase() : null
  const lower = value.toLowerCase().replace(/\.$/, "")
  if (COMMON_VALUES.has(lower)) return null
  if (type === "ip") return IPV4.test(lower) && !isPrivateIp(lower) ? lower : null
  if (type === "domain") return DOMAIN.test(lower) ? lower : null
  return /^(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/.test(lower) ? lower : null
}

function required<T>(items: T[]): T[] {
  // An empty list is a broken download, and must not wipe what is stored.
  if (items.length === 0) throw new Error("the feed was empty or has changed format")
  return items
}

async function pullIpList(
  source: IntelSource,
  url: string,
  severity: IntelIndicator["severity"],
  fetchedAt: string,
): Promise<FeedPull> {
  const text = await (await get(url)).text()
  const values = text.split(/\r?\n/).flatMap((line) => cleanIndicator("ip", line.split(/[\s#;]/)[0]) ?? [])
  return {
    blocklist: {
      source,
      type: "ip",
      severity,
      fetchedAt,
      groups: { "": required([...new Set(values)].slice(0, MAX_LIST_ENTRIES)) },
    },
  }
}

async function pullSpamhaus(fetchedAt: string): Promise<FeedPull> {
  const text = await (await get("https://www.spamhaus.org/drop/drop_v4.json")).text()
  const values = text.split(/\r?\n/).flatMap((line) => line.match(/"cidr"\s*:\s*"(\d+\.\d+\.\d+\.\d+\/\d+)"/)?.[1] ?? [])
  return { blocklist: { source: "Spamhaus", type: "ip", severity: "high", fetchedAt, groups: { "": required(values) } } }
}

async function pullOpenPhish(fetchedAt: string): Promise<FeedPull> {
  const lines = (await (await get("https://openphish.com/feed.txt")).text()).split(/\r?\n/)
  const urls = required([...new Set(lines.flatMap((line) => cleanIndicator("url", line) ?? []))])
  return {
    indicators: urls.slice(0, 1000).map((value) => ({
      id: `openphish-${value}`,
      source: "OpenPhish",
      type: "url",
      value,
      title: "Phishing page",
      description: "Live phishing link reported by OpenPhish.",
      severity: "high",
      relatedApts: [],
      fetchedAt,
    })),
  }
}

const BOTVRIJ_LISTS: Array<[string, IntelIndicator["type"]]> = [
  ["domain", "domain"],
  ["hostname", "domain"],
  ["ip-dst", "ip"],
  ["url", "url"],
  ["sha256", "hash"],
  ["sha1", "hash"],
  ["md5", "hash"],
]

async function pullBotvrij(fetchedAt: string): Promise<FeedPull> {
  const lists = await Promise.all(
    BOTVRIJ_LISTS.map(async ([name, type]) => {
      const text = await (await get(`https://www.botvrij.eu/data/ioclist.${name}`)).text()
      return text.split(/\r?\n/).flatMap((line): IntelIndicator[] => {
        // value # type - Report title (id)
        const [raw, note = ""] = line.split(" # ")
        const value = line.startsWith("#") ? null : cleanIndicator(type, raw)
        if (!value) return []
        const title = note.replace(/^\S+ - /, "").replace(/ \(\d+\)\s*$/, "").trim() || "Botvrij indicator"
        return [
          {
            id: `botvrij-${value}`,
            source: "Botvrij",
            type,
            value,
            title,
            description: "Published by Botvrij.eu from a public report.",
            severity: "high",
            relatedApts: aptFromText(title),
            fetchedAt,
          },
        ]
      })
    }),
  )
  return { indicators: required(lists.flat()) }
}

interface MispAttribute {
  type: string
  value: string
  to_ids?: boolean
  comment?: string
}

interface MispSummary {
  uuid: string
  info: string
  date: string
  timestamp: string | number
  Tag?: Array<{ name: string }>
}

async function circlReports(): Promise<MispSummary[]> {
  const manifest = (await (await get(`${CIRCL_BASE}/manifest.json`, 30_000)).json()) as Record<string, Omit<MispSummary, "uuid">>
  const reports = Object.entries(manifest)
    .filter(([uuid, report]) => /^[0-9a-f-]{36}$/i.test(uuid) && report?.info && report.date)
    .map(([uuid, report]) => ({ ...report, uuid }))
  return required(reports).sort((a, b) => b.date.localeCompare(a.date))
}

async function circlAttributes(uuid: string): Promise<MispAttribute[]> {
  const { Event: event } = (await (await get(`${CIRCL_BASE}/${uuid}.json`, 45_000)).json()) as {
    Event?: { Attribute?: MispAttribute[]; Object?: Array<{ Attribute?: MispAttribute[] }> }
  }
  const attributes = [...(event?.Attribute ?? []), ...(event?.Object ?? []).flatMap((object) => object.Attribute ?? [])]
  return attributes.filter((a) => typeof a.value === "string" && (a.to_ids || a.type === "vulnerability"))
}

/** Runs a few downloads at a time. Fails only when nothing could be read. */
async function readReports(reports: MispSummary[]): Promise<Array<{ report: MispSummary; attributes: MispAttribute[] }>> {
  const read: Array<{ report: MispSummary; attributes: MispAttribute[] }> = []
  const queue = [...reports]
  let failure: unknown
  await Promise.all(
    Array.from({ length: 6 }, async () => {
      for (let report = queue.shift(); report; report = queue.shift()) {
        try {
          read.push({ report, attributes: await circlAttributes(report.uuid) })
        } catch (err) {
          failure = err
        }
      }
    }),
  )
  if (read.length === 0) throw failure ?? new Error("no reports could be read")
  return read
}

/** Reports that failed to download are left out, so the next pull tries them again. */
const versionOf = (reports: MispSummary[]) =>
  reports
    .map((report) => `${report.uuid.slice(0, 8)}:${report.timestamp}`)
    .sort()
    .join(",")

const isMaltrail = (report: MispSummary) => /^maltrail\b/i.test(report.info)

function mispIndicator(attribute: MispAttribute, ageDays: number): { type: IntelIndicator["type"]; value: string } | null {
  const parts = attribute.value.split("|")
  const kinds = attribute.type.split("|")
  const at = (pattern: RegExp) => kinds.findIndex((kind) => pattern.test(kind))
  const candidates: Array<[RegExp, IntelIndicator["type"], number]> = [
    // Addresses and domains change hands, so old ones are left out.
    [/^(domain|hostname)$/, "domain", 3 * 365],
    [/^ip-dst$/, "ip", 365],
    [/^url$/, "url", 3 * 365],
    [/^(sha256|sha1|md5)$/, "hash", Infinity],
    [/^vulnerability$/, "cve", Infinity],
  ]
  for (const [pattern, type, maxAge] of candidates) {
    const index = at(pattern)
    if (index < 0 || ageDays > maxAge) continue
    const value = cleanIndicator(type, parts[index] ?? "")
    if (value) return { type, value }
  }
  return null
}

async function pullCircl(fetchedAt: string, version?: string): Promise<FeedPull> {
  // Daily scanner lists say nothing about an attack, and Maltrail has its own feed.
  const reports = (await circlReports()).filter((r) => !isMaltrail(r) && !/\bIDS alerts\b/i.test(r.info))
  const aptsIn = (report: MispSummary) =>
    aptFromText(`${report.info} ${(report.Tag ?? []).map((tag) => tag.name).join(" ")}`.replace(/_/g, " "))
  const tracked = reports.filter((report) => aptsIn(report).length > 0)
  const wanted = [...new Set([...tracked, ...reports.slice(0, CIRCL_RECENT_REPORTS)])]
  if (version && version === versionOf(wanted)) return { unchanged: true }

  const read = await readReports(wanted)
  const found = new Map<string, IntelIndicator>()
  for (const { report, attributes } of read) {
    const relatedApts = aptsIn(report)
    const ageDays = (Date.parse(fetchedAt) - Date.parse(report.date)) / DAY_MS
    let count = 0
    for (const attribute of attributes) {
      if (count >= CIRCL_INDICATORS_PER_REPORT) break
      const indicator = mispIndicator(attribute, ageDays)
      const existing = indicator && found.get(indicator.value)
      if (!indicator || (existing && existing.relatedApts.length >= relatedApts.length)) continue
      count++
      found.set(indicator.value, {
        id: `circl-${indicator.value}`,
        source: "CIRCL",
        ...indicator,
        title: report.info.slice(0, 200),
        description: `From a report shared by CIRCL on ${report.date}.`,
        severity: indicator.type === "cve" ? "medium" : "high",
        relatedApts,
        publishedAt: report.date,
        fetchedAt,
      })
    }
  }
  const indicators = [...found.values()].sort(
    (a, b) => b.relatedApts.length - a.relatedApts.length || (b.publishedAt ?? "").localeCompare(a.publishedAt ?? ""),
  )
  return {
    indicators: required(indicators).slice(0, CIRCL_MAX_INDICATORS),
    version: versionOf(read.map(({ report }) => report)),
  }
}

async function pullMaltrail(fetchedAt: string, version?: string): Promise<FeedPull> {
  const wanted = (await circlReports()).filter(isMaltrail).slice(0, MALTRAIL_REPORTS)
  if (version && version === versionOf(wanted)) return { unchanged: true }

  const read = await readReports(required(wanted))
  const groups: Record<string, string[]> = {}
  const seen = new Set<string>()
  for (const { attributes } of read.sort((a, b) => b.report.date.localeCompare(a.report.date))) {
    for (const attribute of attributes) {
      const domain = /^(domain|hostname)$/.test(attribute.type) ? cleanIndicator("domain", attribute.value) : null
      if (!domain || seen.has(domain) || seen.size >= MALTRAIL_MAX_DOMAINS) continue
      seen.add(domain)
      const group = (attribute.comment || "").trim().slice(0, 60)
      ;(groups[group] ??= []).push(domain)
    }
  }
  required([...seen])
  return {
    blocklist: { source: "Maltrail", type: "domain", severity: "medium", fetchedAt, groups },
    version: versionOf(read.map(({ report }) => report)),
  }
}

export const OPEN_FEEDS: Partial<Record<IntelSource, (fetchedAt: string, version?: string) => Promise<FeedPull>>> = {
  CIRCL: pullCircl,
  Maltrail: pullMaltrail,
  Botvrij: pullBotvrij,
  OpenPhish: pullOpenPhish,
  Spamhaus: pullSpamhaus,
  IPsum: (at) => pullIpList("IPsum", "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt", "medium", at),
  EmergingThreats: (at) =>
    pullIpList("EmergingThreats", "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", "medium", at),
  CINS: (at) => pullIpList("CINS", "https://cinsscore.com/list/ci-badguys.txt", "low", at),
  "Blocklist.de": (at) => pullIpList("Blocklist.de", "https://lists.blocklist.de/lists/all.txt", "low", at),
}
