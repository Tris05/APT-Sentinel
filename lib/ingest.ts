import { loadBlocklists, matchBlocklists, type BlocklistIndex } from "./blocklists"
import { aptIdToName, phaseSlugToTitle } from "./data"
import { evaluateRuleAgainstEvent, intelMatchConfidence, intelMatchRule, matchIntel } from "./detection-engine"
import { dispatchAlertEmail } from "./email"
import { archiveEvents, claimNewEvents, releaseEvents } from "./event-log"
import { explainNewDetections } from "./explainer"
import { normalizeEvent } from "./normalize"
import { generateRagExplanation } from "./rag-explainer"
import { appendSyncLog, readStore, updateStore } from "./store"
import type {
  DetectionRecord,
  EmailOutboxEntry,
  IntelIndicator,
  SentinelStoreData,
  StoredRule,
  TelemetryEvent,
} from "./types"

export const MAX_EVENTS_PER_REQUEST = 500
/** Recent events are kept so that sequence rules can look back at them. */
const RETAINED_EVENTS = 1000
/** The same activity within this time adds to its open detection instead of raising another. */
const REPEAT_WINDOW_MS = 24 * 60 * 60 * 1000
const MAX_EMAILS_PER_REQUEST = 20

const SEVERITY_ORDER = { critical: 3, high: 2, medium: 1, low: 0 }

interface Match {
  rule: StoredRule
  event: TelemetryEvent
  confidence: number
  matchedClauses: string[]
  matchedIntel: IntelIndicator[]
  eventIds: string[]
}

export interface IngestResult {
  evaluatedEvents: number
  duplicateEvents: number
  rejected: Array<{ index: number; error: string }>
  rulesChecked: number
  detectionsTriggered: number
  /** Matches that only repeated activity already covered by a detection. */
  repeatedDetections: number
  emailsSent: number
  emailsQueued: number
  emailsFailed: number
  detections: DetectionRecord[]
}

export function defaultEmailThreshold(): number {
  const configured = Number(process.env.ALERT_EMAIL_THRESHOLD)
  return process.env.ALERT_EMAIL_THRESHOLD && configured >= 0 && configured <= 100 ? configured : 85
}

async function mapWithLimit<T, R>(items: T[], limit: number, task: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length)
  let next = 0
  await Promise.all(
    Array.from({ length: Math.min(limit, items.length) }, async () => {
      while (next < items.length) {
        const index = next++
        results[index] = await task(items[index])
      }
    }),
  )
  return results
}

function findMatches(
  events: TelemetryEvent[],
  rules: StoredRule[],
  intel: IntelIndicator[],
  priorEvents: TelemetryEvent[],
  blocklists: BlocklistIndex,
): Match[] {
  const matches: Match[] = []
  const history = [...priorEvents]
  for (const event of events) {
    const before = matches.length
    const listed = matchBlocklists(event, blocklists)
    const listedIntel = listed.map((hit) => hit.indicator)
    for (const rule of rules) {
      const result = evaluateRuleAgainstEvent(rule, event, intel, history, listedIntel)
      if (result.matched) matches.push({ rule, event, ...result })
    }
    if (matches.length === before) {
      // Contact with a known-bad indicator is a detection even when no rule fires.
      const hits = [
        ...matchIntel(event, intel),
        ...listed.filter((hit) => hit.raisesAlert).map((hit) => hit.indicator),
      ].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])
      if (hits.length > 0) {
        matches.push({
          rule: intelMatchRule(hits[0]),
          event,
          confidence: intelMatchConfidence(hits[0]),
          matchedClauses: hits.slice(0, 5).map((ioc) => `${ioc.source} ${ioc.type} indicator: ${ioc.value}`),
          matchedIntel: hits,
          eventIds: [event.id],
        })
      }
    }
    history.push(event)
  }
  return matches
}

/** Two matches with the same key are the same activity happening again. */
function activityKey(ruleId: string, d: Pick<DetectionRecord, "deviceId" | "processName" | "commandLine" | "sourceIp" | "destinationIp">): string {
  return JSON.stringify([ruleId, d.deviceId, d.processName, d.commandLine, d.sourceIp, d.destinationIp].map((v) => v ?? "")).toLowerCase()
}

/** Detections that repeated activity can be added to. A resolved one is over, so a repeat is news. */
function openActivities(detections: DetectionRecord[]): Map<string, DetectionRecord> {
  const cutoff = Date.now() - REPEAT_WINDOW_MS
  const open = new Map<string, DetectionRecord>()
  for (const detection of detections) {
    if (detection.dataOrigin === "demo" || detection.status === "Resolved") continue
    if (Date.parse(detection.lastSeenAt ?? detection.createdAt) < cutoff) continue
    const key = activityKey(detection.ruleId, detection)
    if (!open.has(key)) open.set(key, detection)
  }
  return open
}

function buildDetection(match: Match, intel: IntelIndicator[]): DetectionRecord {
  const { rule, event } = match
  const rag = generateRagExplanation({
    rule,
    event,
    matchedClauses: match.matchedClauses,
    matchedIntel: match.matchedIntel,
    allIntel: intel,
  })
  const aptId = rule.aptId || match.matchedIntel.flatMap((ioc) => ioc.relatedApts)[0] || undefined
  const now = new Date().toISOString()
  return {
    id: `D-${crypto.randomUUID().slice(0, 8).toUpperCase()}`,
    dataOrigin: "live",
    ruleId: rule.id,
    ruleTitle: rule.title,
    mitreTechniques: rule.mitreTechniques,
    eventIds: match.eventIds,
    attackName: aptId ? aptIdToName[aptId] : rule.title,
    aptId,
    phase: rule.phaseId ? phaseSlugToTitle[rule.phaseId] : "Unassigned",
    deviceId: event.deviceId,
    sourceIp: event.sourceIp,
    destinationIp: event.destinationIp,
    processName: event.processName,
    commandLine: event.commandLine,
    confidence: match.confidence,
    summary: rag.summary,
    ragMode: "local-rag",
    ragCitations: rag.citations,
    matchedClauses: match.matchedClauses,
    status: "Active",
    emailSent: false,
    createdAt: now,
    updatedAt: now,
  }
}

interface IngestOptions {
  actor: string
  emailThreshold?: number
  collectorId?: string
}

export async function ingestEvents(
  inputs: unknown[],
  options: IngestOptions,
): Promise<IngestResult> {
  const rejected: IngestResult["rejected"] = []
  const normalized: TelemetryEvent[] = []
  inputs.forEach((input, index) => {
    const result = normalizeEvent(input)
    if (result.event) normalized.push(result.event)
    else rejected.push({ index, error: result.error })
  })

  const snapshot = await readStore()
  const seen = new Set(snapshot.telemetryEvents.map((e) => e.id))
  const events = (await claimNewEvents(normalized.filter((e) => !seen.has(e.id) && seen.add(e.id)))).sort(
    (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
  )
  try {
    return await processEvents(events, snapshot, { rejected, duplicateEvents: normalized.length - events.length }, options)
  } catch (err) {
    releaseEvents(events)
    throw err
  }
}

async function processEvents(
  events: TelemetryEvent[],
  snapshot: SentinelStoreData,
  counts: Pick<IngestResult, "rejected" | "duplicateEvents">,
  options: IngestOptions,
): Promise<IngestResult> {

  const activeRules = snapshot.rules.filter((r) => r.status === "active")
  const { index: blocklists } = await loadBlocklists()
  const matches = findMatches(events, activeRules, snapshot.intelIndicators, snapshot.telemetryEvents, blocklists)

  const open = openActivities(snapshot.detections)
  const detections: DetectionRecord[] = []
  const repeats = new Map<string, number>()
  for (const match of matches) {
    const key = activityKey(match.rule.id, match.event)
    const existing = open.get(key)
    if (existing) {
      repeats.set(existing.id, (repeats.get(existing.id) ?? 0) + 1)
    } else {
      const detection = buildDetection(match, snapshot.intelIndicators)
      open.set(key, detection)
      detections.push(detection)
    }
  }

  const threshold = options.emailThreshold ?? defaultEmailThreshold()
  const toEmail = detections
    .filter((d) => d.confidence >= threshold)
    .sort((a, b) => b.confidence - a.confidence)
    .slice(0, MAX_EMAILS_PER_REQUEST)
  const emails = await mapWithLimit(toEmail, 3, async (detection): Promise<EmailOutboxEntry> => {
    const mail = await dispatchAlertEmail(detection)
    detection.emailStatus = mail.status
    detection.emailSent = mail.status === "sent"
    detection.emailOutboxId = mail.id
    return mail
  })
  const countEmails = (status: EmailOutboxEntry["status"]) => emails.filter((mail) => mail.status === status).length

  const result: IngestResult = {
    evaluatedEvents: events.length,
    ...counts,
    rulesChecked: activeRules.length,
    detectionsTriggered: detections.length,
    repeatedDetections: [...repeats.values()].reduce((sum, count) => sum + count, 0),
    emailsSent: countEmails("sent"),
    emailsQueued: countEmails("queued"),
    emailsFailed: countEmails("failed"),
    detections,
  }
  if (events.length === 0 && !options.collectorId) return result

  await updateStore((store) => {
    const collector = store.collectors?.find((c) => c.id === options.collectorId)
    if (collector) {
      collector.lastSeenAt = new Date().toISOString()
      collector.eventCount += events.length
    }
    if (events.length === 0) return
    store.telemetryEvents = [...events].reverse().concat(store.telemetryEvents).slice(0, RETAINED_EVENTS)
    store.telemetryTotal += events.length
    store.detections.unshift(...[...detections].reverse())
    for (const detection of store.detections) {
      const count = repeats.get(detection.id)
      if (!count) continue
      detection.occurrences = (detection.occurrences ?? 1) + count
      detection.lastSeenAt = new Date().toISOString()
    }
    store.emailOutbox.unshift(...emails)
    // Collectors report every few seconds, which would bury everything else in the log.
    if (options.collectorId && detections.length === 0) return
    appendSyncLog(store, {
      category: "detection",
      message: `Evaluated ${events.length} telemetry event(s) against ${activeRules.length} active rule(s): triggered ${detections.length} detection(s), ${result.emailsSent} alert email(s) sent, ${result.emailsQueued} queued locally, ${result.emailsFailed} failed.`,
      status: detections.length > 0 ? "warning" : "info",
      actor: options.actor,
    })
  })
  // Detections are saved by now, so neither of these may fail the request.
  await archiveEvents(events).catch((err) => console.error("[apt-sentinel] Could not archive events:", err))
  explainNewDetections(detections).catch((err) => console.error("[apt-sentinel] Could not queue explanations:", err))
  return result
}
