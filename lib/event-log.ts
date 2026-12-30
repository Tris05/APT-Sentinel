import { appendFile, mkdir, readdir, readFile, stat, unlink } from "node:fs/promises"
import path from "node:path"
import { queryMatchesEvent } from "./detection-engine"
import { EqlSyntaxError, parseQuery, type EventQuery } from "./eql"
import { DATA_DIR } from "./paths"
import type { TelemetryEvent } from "./types"

/**
 * Every evaluated event, one JSON object per line, in one file per day. The
 * main store only keeps the latest events, so this is what search reads.
 */

const EVENTS_DIR = path.join(DATA_DIR, "events")
const DAY_FILE = /^(\d{4}-\d\d-\d\d)\.ndjson$/
const DAY_MS = 24 * 60 * 60 * 1000
const CLEANUP_INTERVAL_MS = 10 * 60 * 1000
/** A search stops here and says so, rather than holding the server up. */
const SEARCH_BUDGET_MS = 8000

export const MAX_SEARCH_RESULTS = 200

export class EventQueryError extends Error {}

const shared = globalThis as typeof globalThis & { __sentinelEventCleanup?: number }

function limitFromEnv(name: string, fallback: number): number {
  const value = Number(process.env[name])
  return value > 0 ? value : fallback
}

async function dayFiles(): Promise<Array<{ day: string; file: string }>> {
  const names = await readdir(EVENTS_DIR).catch((err: NodeJS.ErrnoException) => {
    if (err.code === "ENOENT") return []
    throw err
  })
  return names
    .flatMap((name) => {
      const day = name.match(DAY_FILE)?.[1]
      return day ? [{ day, file: path.join(EVENTS_DIR, name) }] : []
    })
    .sort((a, b) => b.day.localeCompare(a.day))
}

/** Deletes days that are too old, then the oldest days until the rest fits. */
export async function cleanUpEvents(now = Date.now()): Promise<void> {
  const oldest = new Date(now - limitFromEnv("EVENT_RETENTION_DAYS", 14) * DAY_MS).toISOString().slice(0, 10)
  let room = limitFromEnv("EVENT_MAX_MB", 500) * 1024 * 1024
  for (const [index, { day, file }] of (await dayFiles()).entries()) {
    room -= (await stat(file)).size
    // The newest day always stays, so a small limit cannot delete what just arrived.
    if (index > 0 && (day < oldest || room < 0)) await unlink(file)
  }
}

export async function archiveEvents(events: TelemetryEvent[]): Promise<void> {
  if (events.length === 0) return
  const byDay = new Map<string, string[]>()
  for (const event of events) {
    const day = event.timestamp.slice(0, 10)
    // Years outside 0000-9999 are written differently and would not make a valid name.
    if (!/^\d{4}-\d\d-\d\d$/.test(day)) continue
    byDay.set(day, [...(byDay.get(day) ?? []), JSON.stringify(event)])
  }
  await mkdir(EVENTS_DIR, { recursive: true })
  for (const [day, lines] of byDay) {
    await appendFile(path.join(EVENTS_DIR, `${day}.ndjson`), `${lines.join("\n")}\n`, "utf-8")
  }
  if (Date.now() - (shared.__sentinelEventCleanup ?? 0) > CLEANUP_INTERVAL_MS) {
    shared.__sentinelEventCleanup = Date.now()
    await cleanUpEvents()
  }
}

function hasText(value: unknown, term: string): boolean {
  if (value === null || value === undefined) return false
  if (typeof value === "object") return Object.values(value).some((item) => hasText(item, term))
  return String(value).toLowerCase().includes(term)
}

/** Text is split into words that must all appear. `process where ...` is a full query. */
function compileSearch(text: string): { prefilter: string[]; matches: (event: TelemetryEvent) => boolean } {
  const query = text.trim()
  if (/^\s*sequence\b/i.test(query)) {
    throw new EventQueryError("Sequences span several events, so they only work as rules. Search for one stage instead.")
  }
  if (/^\w+\s+where\s/i.test(query)) {
    let parsed: EventQuery
    try {
      parsed = parseQuery(query) as EventQuery
    } catch (err) {
      if (err instanceof EqlSyntaxError) throw new EventQueryError(err.message)
      throw err
    }
    return { prefilter: [], matches: (event) => queryMatchesEvent(parsed, event) }
  }
  const terms = [...query.matchAll(/"([^"]+)"|(\S+)/g)].map((m) => (m[1] ?? m[2]).toLowerCase())
  return {
    // Compared with the raw line first, which is far cheaper than parsing it.
    prefilter: terms.map((term) => JSON.stringify(term).slice(1, -1)),
    matches: (event) => terms.every((term) => hasText(event, term)),
  }
}

export interface EventSearch {
  query?: string
  category?: string
  since?: string
  limit?: number
  /** `nextCursor` of the previous page. */
  cursor?: string
}

export interface EventSearchResult {
  events: TelemetryEvent[]
  nextCursor?: string
  /** True when the time limit was reached before every event was read. */
  partial: boolean
}

const cursorOf = (event: TelemetryEvent) => `${event.timestamp}|${event.id}`

export async function searchEvents(search: EventSearch): Promise<EventSearchResult> {
  const { prefilter, matches } = compileSearch(search.query ?? "")
  const limit = Math.max(1, Math.min(MAX_SEARCH_RESULTS, search.limit ?? 100))
  const deadline = Date.now() + SEARCH_BUDGET_MS
  const events: TelemetryEvent[] = []

  for (const { day, file } of await dayFiles()) {
    if (search.cursor && day > search.cursor.slice(0, 10)) continue
    if (search.since && day < search.since.slice(0, 10)) break
    if (Date.now() > deadline) return { events, partial: true, nextCursor: events.length ? cursorOf(events.at(-1)!) : undefined }

    const found: TelemetryEvent[] = []
    for (const line of (await readFile(file, "utf-8")).split("\n")) {
      if (!line) continue
      if (prefilter.length > 0) {
        const lower = line.toLowerCase()
        if (!prefilter.every((term) => lower.includes(term))) continue
      }
      let event: TelemetryEvent
      try {
        event = JSON.parse(line) as TelemetryEvent
      } catch {
        // A line cut short by a crash is not worth failing the search for.
        continue
      }
      if (search.category && event.category !== search.category) continue
      if (search.since && event.timestamp < search.since) continue
      if (search.cursor && cursorOf(event) >= search.cursor) continue
      if (matches(event)) found.push(event)
    }
    found.sort((a, b) => (cursorOf(a) < cursorOf(b) ? 1 : -1))
    events.push(...found)
    if (events.length > limit) {
      const page = events.slice(0, limit)
      return { events: page, partial: false, nextCursor: cursorOf(page.at(-1)!) }
    }
  }
  return { events, partial: false }
}

export async function eventLogSize(): Promise<{ days: number; bytes: number; oldestDay?: string }> {
  const files = await dayFiles()
  const sizes = await Promise.all(files.map(({ file }) => stat(file).then((info) => info.size)))
  return { days: files.length, bytes: sizes.reduce((sum, size) => sum + size, 0), oldestDay: files.at(-1)?.day }
}
