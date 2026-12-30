import { readFile, stat } from "node:fs/promises"
import path from "node:path"
import { writeFileAtomic } from "./atomic-file"
import { aptFromText } from "./data"
import { FEEDS } from "./feed-catalog"
import { isPrivateIp } from "./eql"
import { DATA_DIR } from "./paths"
import type { IntelIndicator, IntelSource, TelemetryEvent } from "./types"

/** A long list of bare values. Kept out of the main store, which is rewritten on every change. */
export interface Blocklist {
  source: IntelSource
  type: "ip" | "domain"
  severity: IntelIndicator["severity"]
  fetchedAt: string
  /** Changes when the feed does, so unchanged lists are not downloaded again. */
  version?: string
  /** Values by the malware or attacker they belong to. Lists that do not say use "". */
  groups: Record<string, string[]>
}

export type BlocklistFile = Partial<Record<IntelSource, Blocklist>>

interface Entry {
  list: Blocklist
  group: string
}

export interface BlocklistIndex {
  values: Map<string, Entry[]>
  /** Networks by prefix length, then by network address. */
  networks: Map<number, Map<number, Entry>>
}

export interface BlocklistHit {
  indicator: IntelIndicator
  /** False when the hit only adds context, such as a known scanner knocking on the door. */
  raisesAlert: boolean
}

const FILE = path.join(DATA_DIR, "blocklists.json")
const EMPTY: BlocklistIndex = { values: new Map(), networks: new Map() }

const shared = globalThis as typeof globalThis & {
  __sentinelBlocklists?: { stamp: string; file: BlocklistFile; index: BlocklistIndex }
}

const countOf = (list: Blocklist) => Object.values(list.groups).reduce((sum, values) => sum + values.length, 0)

function ipToInt(ip: string): number | null {
  const parts = ip.split(".")
  if (parts.length !== 4) return null
  let value = 0
  for (const part of parts) {
    const octet = Number(part)
    if (!/^\d{1,3}$/.test(part) || octet > 255) return null
    value = value * 256 + octet
  }
  return value
}

const networkOf = (address: number, prefix: number) => Math.floor(address / 2 ** (32 - prefix))

export function buildIndex(file: BlocklistFile): BlocklistIndex {
  const index: BlocklistIndex = { values: new Map(), networks: new Map() }
  for (const list of Object.values(file)) {
    for (const [group, values] of Object.entries(list.groups)) {
      const entry = { list, group }
      for (const value of values) {
        const [address, prefixText] = value.split("/")
        if (list.type === "ip" && prefixText !== undefined) {
          const start = ipToInt(address)
          const prefix = Number(prefixText)
          if (start === null || !(prefix >= 8 && prefix <= 32)) continue
          const byNetwork = index.networks.get(prefix) ?? new Map<number, Entry>()
          byNetwork.set(networkOf(start, prefix), entry)
          index.networks.set(prefix, byNetwork)
          continue
        }
        const existing = index.values.get(value)
        if (existing) existing.push(entry)
        else index.values.set(value, [entry])
      }
    }
  }
  return index
}

async function load(): Promise<{ file: BlocklistFile; index: BlocklistIndex }> {
  let stamp: string
  try {
    const info = await stat(FILE)
    stamp = `${info.mtimeMs}:${info.size}`
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return { file: {}, index: EMPTY }
    throw err
  }
  if (shared.__sentinelBlocklists?.stamp !== stamp) {
    const file = JSON.parse(await readFile(FILE, "utf-8")) as BlocklistFile
    shared.__sentinelBlocklists = { stamp, file, index: buildIndex(file) }
  }
  return shared.__sentinelBlocklists
}

/** The lists can always be downloaded again, so a damaged file must not stop detection. */
export async function loadBlocklists(): Promise<{ file: BlocklistFile; index: BlocklistIndex }> {
  try {
    return await load()
  } catch (err) {
    console.error("[apt-sentinel] Could not read the blocklists. Pull the feeds again:", err)
    return { file: {}, index: EMPTY }
  }
}

/** Call inside `updateStore`, whose lock also protects this file. */
export async function saveBlocklists(change: (file: BlocklistFile) => void): Promise<void> {
  const file = { ...(await loadBlocklists()).file }
  change(file)
  await writeFileAtomic(FILE, JSON.stringify(file))
}

export function blocklistCounts(file: BlocklistFile): Partial<Record<IntelSource, number>> {
  return Object.fromEntries(Object.entries(file).map(([source, list]) => [source, countOf(list)]))
}

function toIndicator(value: string, { list, group }: Entry): IntelIndicator {
  const label = FEEDS.find((feed) => feed.id === list.source)?.label ?? list.source
  const name = group.replace(/_/g, " ")
  const isActor = /^apt /i.test(name)
  return {
    id: `${list.source}-${value}`,
    source: list.source,
    type: list.type,
    value,
    title: name ? `${isActor ? "Attacker" : "Malware"} domain: ${name}` : `Listed by ${label}`,
    description: `${value} is on the ${label} blocklist${name ? ` for ${name}` : ""}.`,
    severity: isActor ? "high" : list.severity,
    relatedApts: aptFromText(name),
    fetchedAt: list.fetchedAt,
  }
}

function lookupIp(ip: string | undefined, index: BlocklistIndex): IntelIndicator[] {
  if (!ip || isPrivateIp(ip)) return []
  const hits = (index.values.get(ip) ?? []).filter((entry) => entry.list.type === "ip").map((entry) => toIndicator(ip, entry))
  const address = ipToInt(ip)
  if (address !== null) {
    for (const [prefix, networks] of index.networks) {
      const entry = networks.get(networkOf(address, prefix))
      if (entry) hits.push(toIndicator(ip, entry))
    }
  }
  return hits
}

/** Checks the name and its parents, so a subdomain of a listed domain also counts. */
function lookupDomain(domain: string, index: BlocklistIndex): IntelIndicator[] {
  const labels = domain.toLowerCase().replace(/\.$/, "").split(".")
  for (let i = 0; i <= labels.length - 2; i++) {
    const name = labels.slice(i).join(".")
    const entries = index.values.get(name)?.filter((entry) => entry.list.type === "domain")
    if (entries?.length) return entries.map((entry) => toIndicator(name, entry))
  }
  return []
}

function urlHosts(event: TelemetryEvent): string[] {
  const text = [event.url, event.commandLine, event.message].filter(Boolean).join("\n")
  return [...text.matchAll(/\bhttps?:\/\/(?:[^\s/@'"]*@)?([a-z0-9.-]+)/gi)].map((match) => match[1]).slice(0, 50)
}

export function matchBlocklists(event: TelemetryEvent, index: BlocklistIndex): BlocklistHit[] {
  if (index.values.size === 0 && index.networks.size === 0) return []

  const contacted: IntelIndicator[] = [...lookupIp(event.destinationIp, index)]
  for (const host of new Set([event.destinationDomain, ...urlHosts(event)])) {
    if (host) contacted.push(...(ipToInt(host) === null ? lookupDomain(host, index) : lookupIp(host, index)))
  }
  // Listed addresses constantly probe anything online. That matters only if one got in.
  const loggedOn = event.eventCode === 4624
  const hits = [
    ...contacted.map((indicator) => ({ indicator, raisesAlert: true })),
    ...lookupIp(event.sourceIp, index).map((indicator) => ({ indicator, raisesAlert: loggedOn })),
  ]
  return [...new Map(hits.map((hit) => [hit.indicator.id, hit])).values()]
}
