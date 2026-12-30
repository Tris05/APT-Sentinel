import { ipInCidr, parseQuery, type EventQuery, type Expr, type Literal, type Query, type SequenceQuery } from "./eql"
import { isKnownField, readField } from "./fields"
import type { IntelIndicator, StoredRule, TelemetryEvent } from "./types"

type Scalar = string | number | boolean

export interface EvaluationResult {
  matched: boolean
  confidence: number
  matchedClauses: string[]
  matchedIntel: IntelIndicator[]
  /** Events that satisfied the rule. More than one for sequences. */
  eventIds: string[]
}

const NO_MATCH: EvaluationResult = {
  matched: false,
  confidence: 0,
  matchedClauses: [],
  matchedIntel: [],
  eventIds: [],
}

const HEADER_CATEGORIES: Record<string, string[]> = {
  sysmon: ["process", "registry", "network", "file", "dns", "library"],
  security: ["authentication", "process"],
}

function categoryMatches(header: string, event: TelemetryEvent): boolean {
  return header === "any" || header === event.category || Boolean(HEADER_CATEGORIES[header]?.includes(event.category))
}

const patternCache = new Map<string, RegExp>()

function cachedRegex(key: string, build: () => RegExp): RegExp {
  let regex = patternCache.get(key)
  if (!regex) {
    if (patternCache.size > 5000) patternCache.clear()
    regex = build()
    patternCache.set(key, regex)
  }
  return regex
}

function wildcardRegex(pattern: string): RegExp {
  return cachedRegex(`w:${pattern}`, () => {
    const body = pattern
      .replace(/[.+^${}()|[\]\\]/g, "\\$&")
      .replace(/\*+/g, "[\\s\\S]*")
      .replace(/\?/g, "[\\s\\S]")
    return new RegExp(`^${body}$`, "i")
  })
}

function equals(actual: Scalar, expected: Scalar): boolean {
  if (typeof expected === "number") return typeof actual !== "boolean" && Number(actual) === expected
  return String(actual).toLowerCase() === String(expected).toLowerCase()
}

/** `:` accepts wildcards. Without one it matches anywhere in the value. */
function looselyMatches(actual: Scalar, expected: Scalar): boolean {
  if (typeof expected !== "string") return equals(actual, expected)
  if (/[*?]/.test(expected)) return wildcardRegex(expected).test(String(actual))
  return String(actual).toLowerCase().includes(expected.toLowerCase())
}

function resolveLiteral(literal: Literal, event: TelemetryEvent): Scalar[] {
  if (literal.kind === "null") return []
  if (literal.kind !== "field") return [literal.value]
  const values = readField(event, literal.name)
  // Outside of quotes, `process.name : powershell.exe` is a value, not a field.
  return values.length > 0 || isKnownField(literal.name) ? values : [literal.name]
}

function describe(expr: Expr): string {
  switch (expr.type) {
    case "and":
    case "or":
      return `(${expr.items.map(describe).join(` ${expr.type} `)})`
    case "not":
      return `not ${describe(expr.item)}`
    case "scoped":
      return `${expr.category} where ${describe(expr.item)}`
    default:
      return expr.text
  }
}

/** Returns the clauses that made the expression true, or null when it is false. */
function evaluate(expr: Expr, event: TelemetryEvent): string[] | null {
  switch (expr.type) {
    case "and": {
      const clauses: string[] = []
      for (const item of expr.items) {
        const result = evaluate(item, event)
        if (!result) return null
        clauses.push(...result)
      }
      return clauses
    }
    case "or":
      for (const item of expr.items) {
        const result = evaluate(item, event)
        if (result) return result
      }
      return null
    case "not":
      return evaluate(expr.item, event) ? null : [describe(expr)]
    case "scoped":
      return categoryMatches(expr.category, event) ? evaluate(expr.item, event) : null
    case "constant":
      return expr.value ? [expr.text] : null
    default:
      return evaluatePredicate(expr, event) ? [expr.text] : null
  }
}

function evaluatePredicate(
  expr: Extract<Expr, { type: "compare" | "list" | "regex" | "cidr" }>,
  event: TelemetryEvent,
): boolean {
  const actual = readField(event, expr.field)

  if (expr.type === "regex") {
    return expr.patterns.some((pattern) => {
      const regex = cachedRegex(`r:${pattern}`, () => new RegExp(pattern, "i"))
      // Bounded input keeps a badly written pattern from stalling ingestion.
      return actual.some((value) => regex.test(String(value).slice(0, 8192)))
    })
  }

  if (expr.type === "cidr") {
    return actual.some((value) => expr.ranges.some((range) => ipInCidr(String(value), range)))
  }

  if (expr.type === "list") {
    if (actual.length === 0) return false
    const compare = expr.op === ":" ? looselyMatches : equals
    const found = expr.values.some((literal) =>
      resolveLiteral(literal, event).some((expected) => actual.some((value) => compare(value, expected))),
    )
    return expr.negated ? !found : found
  }

  if (expr.value.kind === "null") {
    return expr.op === "!=" ? actual.length > 0 : actual.length === 0
  }

  const expected = resolveLiteral(expr.value, event)
  if (actual.length === 0 || expected.length === 0) return false

  switch (expr.op) {
    case "==":
      return expected.some((e) => actual.some((a) => equals(a, e)))
    case "!=":
      return !expected.some((e) => actual.some((a) => equals(a, e)))
    case ":":
      return expected.some((e) => actual.some((a) => looselyMatches(a, e)))
    default: {
      const left = Number(actual[0])
      const right = Number(expected[0])
      if (Number.isNaN(left) || Number.isNaN(right)) return false
      if (expr.op === ">") return left > right
      if (expr.op === "<") return left < right
      if (expr.op === ">=") return left >= right
      return left <= right
    }
  }
}

function matchEvent(query: EventQuery, event: TelemetryEvent): string[] | null {
  // `a where x or b where y` puts the second category inside the expression, so
  // the header only constrains the parts that do not name their own category.
  if (query.where.type === "or" && query.where.items.some((item) => item.type === "scoped")) {
    for (const item of query.where.items) {
      const scoped: Expr = item.type === "scoped" ? item : { type: "scoped", category: query.category, item }
      const result = evaluate(scoped, event)
      if (result) return result
    }
    return null
  }
  return categoryMatches(query.category, event) ? evaluate(query.where, event) : null
}

function sequenceKey(event: TelemetryEvent, fields: string[]): string | null {
  const parts: string[] = []
  for (const field of fields) {
    // The last value is the most general one, so DOMAIN\user and user correlate.
    const value = readField(event, field).at(-1)
    if (value === undefined) return null
    parts.push(String(value).toLowerCase())
  }
  return JSON.stringify(parts)
}

/**
 * A sequence fires when `event` completes it: the event satisfies the last
 * stage, and earlier events satisfied the previous stages in order, share the
 * same `by` values, and fall inside `maxspan`.
 */
function matchSequence(
  query: SequenceQuery,
  event: TelemetryEvent,
  history: TelemetryEvent[],
): { clauses: string[]; eventIds: string[] } | null {
  const lastIndex = query.stages.length - 1
  const keyFields = (index: number) => [...query.by, ...query.stages[index].by]

  const finalClauses = matchEvent(query.stages[lastIndex].query, event)
  if (!finalClauses) return null
  const key = sequenceKey(event, keyFields(lastIndex))
  if (key === null) return null

  const completedAt = Date.parse(event.timestamp)
  const earliest = query.maxspanMs === undefined ? -Infinity : completedAt - query.maxspanMs
  const candidates = history
    .map((item) => ({ item, at: Date.parse(item.timestamp) }))
    .filter(({ item, at }) => item.id !== event.id && at >= earliest && at <= completedAt)
    .sort((a, b) => a.at - b.at)

  // Working backwards and taking the latest candidate for each stage always
  // leaves the most room for the stages before it, so no backtracking is needed.
  const clauses = [finalClauses]
  const eventIds = [event.id]
  let cursor = candidates.length - 1
  for (let stage = lastIndex - 1; stage >= 0; stage--) {
    let found: string[] | null = null
    for (; cursor >= 0 && !found; cursor--) {
      const { item } = candidates[cursor]
      if (sequenceKey(item, keyFields(stage)) !== key) continue
      found = matchEvent(query.stages[stage].query, item)
      if (found) eventIds.unshift(item.id)
    }
    if (!found) return null
    clauses.unshift(found)
  }
  return { clauses: clauses.flat(), eventIds }
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
}

function indicatorRegex(ioc: IntelIndicator): RegExp {
  return cachedRegex(`i:${ioc.type}:${ioc.value}`, () => {
    // 1.2.3.4 must not match 11.2.3.45, and evil.com must not match notevil.com
    // or evil.com.au. A subdomain of an indicator does count.
    const before = ioc.type === "domain" ? "(?<![\\w-])" : "(?<![\\w.-])"
    return new RegExp(`${before}${escapeRegex(ioc.value)}(?![\\w-]|\\.\\w)`, "i")
  })
}

const normalizeUrl = (url: string) => url.toLowerCase().replace(/\/+$/, "")

/** The host of a link to a whole site. A link to one page says nothing about the rest of its site. */
function siteHost(url: string): string | null {
  return url.match(/^https?:\/\/([^/?#:]+)(?::\d+)?\/?$/i)?.[1].toLowerCase() ?? null
}

const needles = new WeakMap<IntelIndicator, string>()

function needleOf(ioc: IntelIndicator): string {
  let needle = needles.get(ioc)
  if (needle === undefined) {
    needle = ioc.type === "url" ? normalizeUrl(ioc.value) : ioc.value.toLowerCase()
    needles.set(ioc, needle)
  }
  return needle
}

export function matchIntel(event: TelemetryEvent, indicators: IntelIndicator[]): IntelIndicator[] {
  const haystack = [
    event.destinationIp,
    event.sourceIp,
    event.destinationDomain,
    event.url,
    event.commandLine,
    event.fileName,
    event.fileHash,
    event.registryValueData,
    event.message,
  ]
    .filter(Boolean)
    .join("\n")
  if (!haystack) return []
  const lower = haystack.toLowerCase()
  const domain = event.destinationDomain?.toLowerCase()

  return indicators.filter((ioc) => {
    const needle = needleOf(ioc)
    if (!needle) return false
    if (ioc.type === "url") {
      if (domain && siteHost(ioc.value) === domain) return true
      // http://a.b/x must not match http://a.b/xyz.
      const at = lower.indexOf(needle)
      return at >= 0 && !/[\w.-]/.test(lower[at + needle.length] ?? "")
    }
    return lower.includes(needle) && indicatorRegex(ioc).test(haystack)
  })
}

const SEVERITY_BASE: Record<NonNullable<StoredRule["level"]>, number> = {
  critical: 84,
  high: 76,
  medium: 66,
  low: 54,
}

function scoreConfidence(level: StoredRule["level"], clauses: number, intelHits: number, modifier: number): number {
  const score =
    SEVERITY_BASE[level || "medium"] + Math.min(16, clauses * 4) + (intelHits > 0 ? 12 : 0) + modifier
  return Math.max(15, Math.min(99, Math.round(score)))
}

const queryCache = new Map<string, Query | null>()

function parseCached(source: string): Query | null {
  let query = queryCache.get(source)
  if (query === undefined) {
    try {
      query = parseQuery(source)
    } catch {
      query = null
    }
    if (queryCache.size > 5000) queryCache.clear()
    queryCache.set(source, query)
  }
  return query
}

export function evaluateRuleAgainstEvent(
  rule: StoredRule,
  event: TelemetryEvent,
  intelIndicators: IntelIndicator[],
  history: TelemetryEvent[] = [],
  /** Indicators already known to match, such as blocklist hits. */
  knownIntel: IntelIndicator[] = [],
): EvaluationResult {
  const query = parseCached(rule.elkQuery)
  if (!query) return NO_MATCH

  let matchedClauses: string[]
  let eventIds = [event.id]
  if (query.type === "sequence") {
    const result = matchSequence(query, event, history)
    if (!result) return NO_MATCH
    matchedClauses = result.clauses
    eventIds = result.eventIds
  } else {
    const result = matchEvent(query, event)
    if (!result) return NO_MATCH
    matchedClauses = result
  }

  const matchedIntel = [...matchIntel(event, intelIndicators), ...knownIntel]
  return {
    matched: true,
    confidence: scoreConfidence(rule.level, matchedClauses.length, matchedIntel.length, rule.confidenceModifier),
    matchedClauses,
    matchedIntel,
    eventIds,
  }
}

/** Runs a single-event query, for searching stored events. */
export function queryMatchesEvent(query: EventQuery, event: TelemetryEvent): boolean {
  return matchEvent(query, event) !== null
}

/** The implicit rule behind a detection raised by a threat-intelligence match alone. */
export function intelMatchRule(ioc: IntelIndicator): StoredRule {
  return {
    id: `intel-${ioc.id}`,
    title: `Threat intelligence match: ${ioc.value}`,
    description: ioc.title,
    aptId: ioc.relatedApts[0],
    format: "elk",
    elkQuery: "",
    source: "builtin",
    sourceRef: ioc.source,
    status: "active",
    level: ioc.severity,
    mitreTechniques: [],
    confidenceModifier: 0,
    author: ioc.source,
    createdAt: ioc.fetchedAt,
    updatedAt: ioc.fetchedAt,
  }
}

export function intelMatchConfidence(ioc: IntelIndicator): number {
  return scoreConfidence(ioc.severity, 1, 1, 0)
}
