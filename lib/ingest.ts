import { aptIdToName, phaseSlugToTitle } from "./data"
import { evaluateRuleAgainstEvent, intelMatchConfidence, intelMatchRule, matchIntel } from "./detection-engine"
import { dispatchAlertEmail } from "./email"
import { normalizeEvent } from "./normalize"
import { generateRagExplanation } from "./rag-explainer"
import { appendSyncLog, readStore, updateStore } from "./store"
import type { DetectionRecord, EmailOutboxEntry, IntelIndicator, StoredRule, TelemetryEvent } from "./types"

export const MAX_EVENTS_PER_REQUEST = 500
/** Recent events are kept so that sequence rules can look back at them. */
const RETAINED_EVENTS = 500
const MAX_EMAILS_PER_REQUEST = 20
const EXPLANATION_CONCURRENCY = 5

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
): Match[] {
  const matches: Match[] = []
  const history = [...priorEvents]
  for (const event of events) {
    const before = matches.length
    for (const rule of rules) {
      const result = evaluateRuleAgainstEvent(rule, event, intel, history)
      if (result.matched) matches.push({ rule, event, ...result })
    }
    if (matches.length === before) {
      // Contact with a known-bad indicator is a detection even when no rule fires.
      const hits = matchIntel(event, intel).sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity])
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

async function buildDetection(match: Match, intel: IntelIndicator[]): Promise<DetectionRecord> {
  const { rule, event } = match
  const rag = await generateRagExplanation({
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
    ragMode: rag.ragMode,
    ragCitations: rag.citations,
    matchedClauses: match.matchedClauses,
    status: "Active",
    emailSent: false,
    createdAt: now,
    updatedAt: now,
  }
}

export async function ingestEvents(
  inputs: unknown[],
  options: { actor: string; emailThreshold?: number },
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
  const events = normalized
    .filter((e) => !seen.has(e.id) && seen.add(e.id))
    .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))

  const activeRules = snapshot.rules.filter((r) => r.status === "active")
  const matches = findMatches(events, activeRules, snapshot.intelIndicators, snapshot.telemetryEvents)
  const detections = await mapWithLimit(matches, EXPLANATION_CONCURRENCY, (match) =>
    buildDetection(match, snapshot.intelIndicators),
  )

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
    duplicateEvents: normalized.length - events.length,
    rejected,
    rulesChecked: activeRules.length,
    detectionsTriggered: detections.length,
    emailsSent: countEmails("sent"),
    emailsQueued: countEmails("queued"),
    emailsFailed: countEmails("failed"),
    detections,
  }
  if (events.length === 0) return result

  await updateStore((store) => {
    store.telemetryEvents = [...events].reverse().concat(store.telemetryEvents).slice(0, RETAINED_EVENTS)
    store.telemetryTotal += events.length
    store.detections.unshift(...[...detections].reverse())
    store.emailOutbox.unshift(...emails)
    appendSyncLog(store, {
      category: "detection",
      message: `Evaluated ${events.length} telemetry event(s) against ${activeRules.length} active rule(s): triggered ${detections.length} detection(s), ${result.emailsSent} alert email(s) sent, ${result.emailsQueued} queued locally, ${result.emailsFailed} failed.`,
      status: detections.length > 0 ? "warning" : "info",
      actor: options.actor,
    })
  })
  return result
}
