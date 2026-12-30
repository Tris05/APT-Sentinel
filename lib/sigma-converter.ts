import yaml from "js-yaml"
import type { AptId, PhaseId } from "./data"
import { collectClauses, EqlSyntaxError, parseQuery, stripKqlPrefix, type Expr, type Literal, type Query } from "./eql"

export interface SigmaDocument {
  title?: string
  id?: string
  status?: string
  description?: string
  author?: string
  date?: string
  modified?: string
  references?: string[]
  tags?: string[]
  logsource?: {
    category?: string
    product?: string
    service?: string
  }
  detection?: Record<string, unknown> & {
    condition?: string
    timeframe?: string
  }
  falsepositives?: string[]
  level?: string
}

export interface RuleValidationResult {
  valid: boolean
  errors: string[]
  warnings: string[]
  extractedTechniques: string[]
  extractedClauses: string[]
  title?: string
  level?: "low" | "medium" | "high" | "critical"
}

export interface ConversionResult {
  success: boolean
  output: string
  errors: string[]
  warnings: string[]
  mitreTechniques: string[]
  title?: string
  description?: string
  level?: "low" | "medium" | "high" | "critical"
}

const LOGSOURCE_TO_EQL: Record<string, string> = {
  process_creation: "process",
  process_access: "process",
  image_load: "library",
  network_connection: "network",
  firewall: "network",
  proxy: "network",
  dns_query: "dns",
  dns: "dns",
  registry_set: "registry",
  registry_add: "registry",
  registry_delete: "registry",
  registry_event: "registry",
  registry_rename: "registry",
  file_event: "file",
  file_change: "file",
  file_delete: "file",
  file_rename: "file",
  ps_script: "any",
  ps_module: "any",
  powershell: "any",
  authentication: "authentication",
  sysmon: "sysmon",
  security: "security",
}

const SIGMA_FIELD_TO_ECS: Record<string, string> = {
  CommandLine: "process.command_line",
  ParentCommandLine: "process.parent.command_line",
  Image: "process.executable",
  ProcessName: "process.name",
  ParentImage: "process.parent.executable",
  ParentProcessName: "process.parent.name",
  OriginalFileName: "process.pe.original_file_name",
  CurrentDirectory: "process.working_directory",
  User: "user.name",
  SubjectUserName: "winlog.event_data.SubjectUserName",
  ParentUser: "winlog.event_data.ParentUser",
  LogonId: "winlog.event_data.SubjectLogonId",
  IntegrityLevel: "winlog.event_data.IntegrityLevel",
  sha256: "file.hash.sha256",
  md5: "file.hash.md5",
  SourceIp: "source.ip",
  SourceAddress: "source.ip",
  SourcePort: "source.port",
  DestinationIp: "destination.ip",
  DestinationAddress: "destination.ip",
  DestinationPort: "destination.port",
  DestinationHostname: "destination.domain",
  QueryName: "dns.question.name",
  QueryResults: "dns.resolved_ip",
  TargetObject: "registry.path",
  Details: "registry.data.strings",
  EventType: "event.action",
  TargetFilename: "file.path",
  FileName: "file.name",
  ScriptBlockText: "powershell.file.script_block_text",
  EventID: "event.code",
  Provider_Name: "event.provider",
  Channel: "winlog.channel",
  LogonType: "winlog.event_data.LogonType",
  TargetUserName: "winlog.event_data.TargetUserName",
  TaskName: "winlog.event_data.TaskName",
  ServiceName: "winlog.event_data.ServiceName",
  ImagePath: "winlog.event_data.ImagePath",
  Message: "message",
}

const ECS_TO_SIGMA_FIELD: Record<string, string> = Object.entries(SIGMA_FIELD_TO_ECS).reduce(
  (acc, [sigmaField, ecsField]) => {
    if (!acc[ecsField]) acc[ecsField] = sigmaField
    return acc
  },
  {
    "process.command_line": "CommandLine",
    "source.ip": "SourceIp",
    "destination.ip": "DestinationIp",
    "destination.port": "DestinationPort",
    "destination.domain": "DestinationHostname",
    "registry.path": "TargetObject",
    "registry.value_data": "Details",
    "file.path": "TargetFilename",
    "file.name": "FileName",
    "user.id": "User",
    "user.name": "User",
    "event.code": "EventID",
  } as Record<string, string>,
)

export function extractMitreTechniquesFromTags(tags?: string[]): string[] {
  if (!Array.isArray(tags)) return []
  const out = new Set<string>()
  for (const tag of tags) {
    const match = String(tag).match(/attack\.(t\d{4}(?:\.\d{3})?)/i)
    if (match) out.add(match[1].toUpperCase())
  }
  return Array.from(out)
}

export function extractMitreTechniquesFromText(text: string): string[] {
  const matches = text.match(/\bT\d{4}(?:\.\d{3})?\b/gi) || []
  return Array.from(new Set(matches.map((m) => m.toUpperCase())))
}

function normalizeLevel(level?: string): "low" | "medium" | "high" | "critical" {
  const l = (level || "").toLowerCase()
  if (l === "critical" || l === "high" || l === "medium" || l === "low") return l
  return "medium"
}

class SigmaCompileError extends Error {}

function quote(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`
}

function anyOf(clauses: string[]): string {
  return clauses.length === 1 ? clauses[0] : `(${clauses.join(" or ")})`
}

function allOf(clauses: string[]): string {
  return clauses.length === 1 ? clauses[0] : `(${clauses.join(" and ")})`
}

const SUPPORTED_MODIFIERS = new Set([
  "contains",
  "startswith",
  "endswith",
  "all",
  "re",
  "i",
  "cidr",
  "windash",
  "exists",
  "cased",
  "gt",
  "gte",
  "lt",
  "lte",
])

const NUMERIC_MODIFIERS: Record<string, string> = { gt: ">", gte: ">=", lt: "<", lte: "<=" }

/** Sigma's `windash`: a flag may be introduced by any of these characters. */
function expandWindash(value: string): string[] {
  const variants = ["-", "/", "\u2013", "\u2014", "\u2015"].map((dash) => value.replace(/(^|\s)[-/](?=\S)/g, `$1${dash}`))
  return Array.from(new Set([value, ...variants]))
}

function wrapWildcards(value: string, modifiers: string[]): string {
  if (modifiers.includes("contains")) return `*${value}*`
  if (modifiers.includes("startswith")) return `${value}*`
  if (modifiers.includes("endswith")) return `*${value}`
  return value
}

/** Sysmon stores every hash in one `Hashes` field as `MD5=...,SHA256=...`. */
function compileHashes(values: unknown[], join: (clauses: string[]) => string): string {
  return join(
    values.map((value) => {
      const text = String(value).replace(/\*/g, "")
      const [, algorithm, digest] = text.match(/^(MD5|SHA1|SHA256|IMPHASH)=([0-9a-f]+)$/i) || []
      const hash = digest || text
      if (!/^[0-9a-f]+$/i.test(hash)) throw new SigmaCompileError(`"${text}" is not a usable hash value.`)
      if (algorithm?.toUpperCase() === "IMPHASH") return `process.pe.imphash : ${quote(hash)}`
      const byLength: Record<number, string> = { 32: "md5", 40: "sha1", 64: "sha256" }
      const name = algorithm?.toLowerCase() || byLength[hash.length]
      if (!name) throw new SigmaCompileError(`Could not tell which algorithm produced the hash "${text}".`)
      return `process.hash.${name} : ${quote(hash)}`
    }),
  )
}

function compileFieldPredicate(fieldSpec: string, rawValue: unknown): string {
  const [sigmaField, ...rest] = fieldSpec.split("|")
  const modifiers = rest.map((m) => m.toLowerCase())
  const unsupported = modifiers.filter((m) => !SUPPORTED_MODIFIERS.has(m))
  if (unsupported.length > 0) {
    // Ignoring a modifier would deploy a rule that means something else.
    throw new SigmaCompileError(`Unsupported Sigma modifier "${unsupported.join("|")}" on field "${sigmaField}".`)
  }

  // A bare `|all` key holds keywords to look for anywhere in the event message.
  const field = sigmaField === "" ? "message" : SIGMA_FIELD_TO_ECS[sigmaField] || sigmaField
  const values = Array.isArray(rawValue) ? rawValue : [rawValue]
  const join = modifiers.includes("all") ? allOf : anyOf

  if (values.length === 0) throw new SigmaCompileError(`Field "${sigmaField}" has an empty value list.`)
  if (values.some((v) => typeof v === "object" && v !== null)) {
    throw new SigmaCompileError(`Field "${sigmaField}" has a nested value, which Sigma does not allow.`)
  }

  if (modifiers.includes("exists")) {
    return `${field} ${values[0] === false || values[0] === "false" ? "==" : "!="} null`
  }
  if (modifiers.includes("re")) {
    // regex~ already ignores case, and neither Elastic nor JavaScript accepts an inline (?i).
    return join(values.map((v) => `${field} regex~ ${quote(String(v).replace(/^\(\?i\)/, ""))}`))
  }
  if (modifiers.includes("cidr")) {
    return join(values.map((v) => `cidrMatch(${field}, ${quote(String(v))})`))
  }
  const numeric = modifiers.find((m) => NUMERIC_MODIFIERS[m])
  if (numeric) {
    return join(
      values.map((v) => {
        if (v === null || v === "" || Number.isNaN(Number(v))) {
          throw new SigmaCompileError(`Modifier "${numeric}" on "${sigmaField}" needs a number.`)
        }
        return `${field} ${NUMERIC_MODIFIERS[numeric]} ${Number(v)}`
      }),
    )
  }
  if (sigmaField === "Hashes") return compileHashes(values, join)
  if (sigmaField === "Initiated") {
    return String(values[0]).toLowerCase() === "true"
      ? 'network.direction : ("outbound", "egress")'
      : 'network.direction : ("inbound", "ingress")'
  }

  const hasPosition = modifiers.some((m) => m === "contains" || m === "startswith" || m === "endswith")
  const compiled = values.map((v) => {
    if (v === null || v === undefined) return `${field} == null`
    if ((typeof v === "number" || typeof v === "boolean") && !hasPosition) return `${field} == ${v}`
    const variants = modifiers.includes("windash") ? expandWindash(String(v)) : [String(v)]
    return anyOf(
      variants.map((variant) => {
        const pattern = sigmaField === "" ? `*${variant}*` : wrapWildcards(variant, modifiers)
        return `${field} ${/[*?]/.test(pattern) ? ":" : "=="} ${quote(pattern)}`
      }),
    )
  })
  if (compiled.length === 1 || modifiers.includes("all")) return join(compiled)

  // Collapse `f == "a" or f == "b"` into a list, which is what an analyst would write.
  if (values.every((v) => typeof v === "number")) return `${field} in (${values.join(", ")})`
  if (values.every((v) => typeof v === "string") && !modifiers.includes("windash")) {
    const patterns = values.map((v) => (sigmaField === "" ? `*${v}*` : wrapWildcards(String(v), modifiers)))
    const wild = patterns.filter((p) => /[*?]/.test(p)).length
    if (wild === patterns.length) return `${field} : (${patterns.map(quote).join(", ")})`
    if (wild === 0) return `${field} in (${patterns.map(quote).join(", ")})`
  }
  return anyOf(compiled)
}

function compileSelectionBlock(block: unknown): string {
  if (Array.isArray(block)) {
    if (block.length === 0) throw new SigmaCompileError("A detection block is empty.")
    return anyOf(block.map((item) => compileSelectionBlock(item)))
  }
  if (typeof block !== "object" || block === null) {
    return `message : ${quote(`*${String(block)}*`)}`
  }
  const entries = Object.entries(block as Record<string, unknown>)
  if (entries.length === 0) throw new SigmaCompileError("A detection block is empty.")
  return allOf(entries.map(([field, val]) => compileFieldPredicate(field, val)))
}

function tokenizeCondition(cond: string): string[] {
  const tokens: string[] = []
  let i = 0
  while (i < cond.length) {
    if (/\s/.test(cond[i])) {
      i++
      continue
    }
    if (cond[i] === "(" || cond[i] === ")") {
      tokens.push(cond[i])
      i++
      continue
    }
    const rest = cond.slice(i)
    const quantMatch = rest.match(/^(1|all)\s+of\s+([a-zA-Z0-9_*]+)/i)
    if (quantMatch) {
      tokens.push(`${quantMatch[1].toLowerCase()} of ${quantMatch[2]}`)
      i += quantMatch[0].length
      continue
    }
    const wordMatch = rest.match(/^[^\s()]+/)
    if (wordMatch) {
      tokens.push(wordMatch[0])
      i += wordMatch[0].length
      continue
    }
    i++
  }
  return tokens
}

function resolveConditionTokens(
  condition: string,
  compiledSelections: Record<string, string>,
): { expression: string; errors: string[] } {
  const errors: string[] = []
  const tokens = tokenizeCondition(condition)
  const selectionNames = Object.keys(compiledSelections)
  const out: string[] = []

  for (const tok of tokens) {
    const lower = tok.toLowerCase()
    if (lower === "and" || lower === "or" || lower === "not" || tok === "(" || tok === ")") {
      out.push(lower)
      continue
    }
    if (lower === "|" || lower.startsWith("count(") || lower === "near") {
      // Dropping the aggregation would turn "more than 5 of these" into "any one of these".
      errors.push("Aggregations and pipes in a Sigma condition are not supported.")
      break
    }

    const quantMatch = tok.match(/^(1|all)\s+of\s+(.+)$/i)
    if (quantMatch) {
      const quantifier = quantMatch[1].toLowerCase()
      const pattern = quantMatch[2]
      const matchedKeys =
        pattern.toLowerCase() === "them"
          ? selectionNames.filter((name) => !name.startsWith("_"))
          : selectionNames.filter((name) => {
              const regex = new RegExp("^" + pattern.replace(/\*/g, ".*") + "$")
              return regex.test(name)
            })
      if (matchedKeys.length === 0) {
        errors.push(`Condition selector "${tok}" matched no detection blocks.`)
      } else {
        const joiner = quantifier === "all" ? " and " : " or "
        const joined = matchedKeys.map((k) => compiledSelections[k]).join(joiner)
        out.push(matchedKeys.length > 1 ? `(${joined})` : joined)
      }
      continue
    }

    if (compiledSelections[tok]) {
      out.push(compiledSelections[tok])
    } else {
      errors.push(`Unknown detection block "${tok}" referenced in condition.`)
    }
  }

  return {
    expression: out.join(" "),
    errors,
  }
}

export function validateSigmaYaml(sigmaYaml: string): RuleValidationResult {
  const errors: string[] = []
  const warnings: string[] = []

  if (!sigmaYaml.trim()) {
    return {
      valid: false,
      errors: ["Sigma YAML cannot be empty."],
      warnings: [],
      extractedTechniques: [],
      extractedClauses: [],
    }
  }

  let doc: SigmaDocument
  try {
    const parsed = yaml.load(sigmaYaml)
    if (!parsed || typeof parsed !== "object") {
      return {
        valid: false,
        errors: ["YAML did not parse into a valid Sigma rule object."],
        warnings: [],
        extractedTechniques: [],
        extractedClauses: [],
      }
    }
    doc = parsed as SigmaDocument
  } catch (err) {
    return {
      valid: false,
      errors: [`YAML syntax error: ${err instanceof Error ? err.message : String(err)}`],
      warnings: [],
      extractedTechniques: [],
      extractedClauses: [],
    }
  }

  if (!doc.title || typeof doc.title !== "string") {
    errors.push('Missing required "title" string field.')
  }
  if (!doc.logsource || typeof doc.logsource !== "object") {
    errors.push('Missing required "logsource" mapping.')
  } else if (!doc.logsource.category && !doc.logsource.product && !doc.logsource.service) {
    warnings.push('"logsource" has no category, product, or service.')
  }
  if (!doc.detection || typeof doc.detection !== "object") {
    errors.push('Missing required "detection" mapping.')
  } else if (!doc.detection.condition || typeof doc.detection.condition !== "string") {
    errors.push('Missing required "detection.condition" expression.')
  }

  const compiled = compileSigmaToElk(sigmaYaml)
  for (const e of compiled.errors) {
    if (!errors.includes(e)) errors.push(e)
  }
  for (const w of compiled.warnings) {
    if (!warnings.includes(w)) warnings.push(w)
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    extractedTechniques: extractMitreTechniquesFromTags(doc.tags),
    extractedClauses: compiled.success ? extractElkClauses(compiled.output) : [],
    title: doc.title,
    level: normalizeLevel(doc.level),
  }
}

export function compileSigmaToElk(sigmaYaml: string): ConversionResult {
  const errors: string[] = []
  const warnings: string[] = []

  let doc: SigmaDocument
  try {
    const parsed = yaml.load(sigmaYaml)
    if (!parsed || typeof parsed !== "object") {
      return {
        success: false,
        output: "",
        errors: ["Input must be a valid Sigma YAML document."],
        warnings: [],
        mitreTechniques: [],
      }
    }
    doc = parsed as SigmaDocument
  } catch (err) {
    return {
      success: false,
      output: "",
      errors: [`YAML parse error: ${err instanceof Error ? err.message : String(err)}`],
      warnings: [],
      mitreTechniques: [],
    }
  }

  const mitreTechniques = extractMitreTechniquesFromTags(doc.tags)
  const categoryKey = (doc.logsource?.category || doc.logsource?.service || "any").toLowerCase()
  const eqlCategory = LOGSOURCE_TO_EQL[categoryKey] || "any"
  if (!LOGSOURCE_TO_EQL[categoryKey] && categoryKey !== "any") {
    warnings.push(`Unmapped Sigma logsource "${categoryKey}" defaulted to EQL category "any".`)
  }

  if (!doc.detection || typeof doc.detection !== "object") {
    return {
      success: false,
      output: "",
      errors: ['Sigma rule is missing "detection" block.'],
      warnings,
      mitreTechniques,
      title: doc.title,
      description: doc.description,
      level: normalizeLevel(doc.level),
    }
  }

  const compiledSelections: Record<string, string> = {}
  for (const [key, val] of Object.entries(doc.detection)) {
    if (key === "condition" || key === "timeframe") continue
    try {
      compiledSelections[key] = compileSelectionBlock(val)
    } catch (err) {
      if (!(err instanceof SigmaCompileError)) throw err
      return {
        success: false,
        output: "",
        errors: [err.message],
        warnings,
        mitreTechniques,
        title: doc.title,
        description: doc.description,
        level: normalizeLevel(doc.level),
      }
    }
  }

  const condition = doc.detection.condition
  if (!condition || typeof condition !== "string") {
    errors.push('Sigma rule is missing "detection.condition".')
    const fallback = Object.values(compiledSelections).join(" and ")
    return {
      success: false,
      output: fallback ? `${eqlCategory} where ${fallback}` : "",
      errors,
      warnings,
      mitreTechniques,
      title: doc.title,
      description: doc.description,
      level: normalizeLevel(doc.level),
    }
  }

  const resolved = resolveConditionTokens(condition, compiledSelections)
  for (const err of resolved.errors) {
    errors.push(err)
  }

  const extraFilters: string[] = []
  const service = doc.logsource?.service?.toLowerCase()
  if (categoryKey === "ps_script") {
    extraFilters.push("event.code == 4104")
  } else if (categoryKey === "ps_module") {
    extraFilters.push("event.code == 4103")
  } else if (service?.startsWith("powershell")) {
    extraFilters.push(`event.provider : "*PowerShell*"`)
  } else if (doc.logsource?.product === "windows" && eqlCategory === "any" && service) {
    extraFilters.push(`winlog.channel : ${quote(`*${service}*`)}`)
  }

  // Parenthesize so the filter applies to the whole condition, not its last "or" branch.
  const conditionExpr = extraFilters.length > 0 ? `(${resolved.expression})` : resolved.expression
  const output = `${eqlCategory} where ${[conditionExpr, ...extraFilters].join(" and ")}`
  if (errors.length === 0) {
    try {
      parseQuery(output)
    } catch (err) {
      errors.push(`Could not compile the condition "${condition}": ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  return {
    success: errors.length === 0,
    output,
    errors,
    warnings,
    mitreTechniques,
    title: doc.title,
    description: doc.description,
    level: normalizeLevel(doc.level),
  }
}

export function extractElkClauses(query: string): string[] {
  try {
    return collectClauses(parseQuery(query))
  } catch {
    return []
  }
}

const EVENT_CATEGORIES = new Set([
  "process",
  "network",
  "registry",
  "file",
  "library",
  "dns",
  "sysmon",
  "security",
  "any",
  "authentication",
  "email",
])

export function validateElkQuery(query: string): RuleValidationResult {
  const cleaned = stripKqlPrefix(query)
  const extractedTechniques = extractMitreTechniquesFromText(cleaned)

  let parsed: Query
  try {
    parsed = parseQuery(cleaned)
  } catch (err) {
    if (!(err instanceof EqlSyntaxError)) throw err
    return { valid: false, errors: [err.message], warnings: [], extractedTechniques, extractedClauses: [] }
  }

  const errors: string[] = []
  const warnings: string[] = []
  const events = parsed.type === "sequence" ? parsed.stages.map((stage) => stage.query) : [parsed]
  const categories = events.map((event) => event.category)
  for (const event of events) {
    if (event.where.type !== "or") continue
    for (const item of event.where.items) if (item.type === "scoped") categories.push(item.category)
  }
  for (const category of new Set(categories)) {
    if (!EVENT_CATEGORIES.has(category)) {
      errors.push(`Unknown event category "${category}". Use one of: ${Array.from(EVENT_CATEGORIES).join(", ")}.`)
    }
  }
  if (events.some((event) => !event.explicitCategory)) {
    warnings.push('No event category given (for example "process where ..."), so the rule checks every event.')
  }
  if (parsed.type === "sequence" && parsed.stages.length > 1 && parsed.maxspanMs === undefined) {
    warnings.push("The sequence has no maxspan, so its stages can match any distance apart.")
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    extractedTechniques,
    extractedClauses: collectClauses(parsed),
  }
}

type SigmaSelection = Record<string, unknown>

/** Fields where Sigma expects the full path but ECS stores only the file name. */
const NAME_TO_PATH_FIELD: Record<string, string> = {
  "process.name": "Image",
  "process.parent.name": "ParentImage",
  "process.parent_name": "ParentImage",
  "parent.process.name": "ParentImage",
}

function literalValue(literal: Literal): string | number | boolean | null {
  if (literal.kind === "null") return null
  return literal.kind === "field" ? literal.name : literal.value
}

/** Splits `*x*` into the Sigma modifier and value that mean the same thing. */
function fromWildcard(value: string): { modifier: string; value: string } {
  const inner = value.replace(/^\*+|\*+$/g, "")
  if (!inner || /[*?]/.test(inner)) return { modifier: "", value }
  const leading = value.startsWith("*")
  const trailing = value.endsWith("*")
  if (leading && trailing) return { modifier: "|contains", value: inner }
  if (trailing) return { modifier: "|startswith", value: inner }
  if (leading) return { modifier: "|endswith", value: inner }
  return { modifier: "", value }
}

function toSigmaSelections(field: string, op: string, literals: Literal[]): SigmaSelection[] {
  const pathField = NAME_TO_PATH_FIELD[field.toLowerCase()]
  const sigmaField = pathField || ECS_TO_SIGMA_FIELD[field] || field
  const grouped = new Map<string, Array<string | number | boolean | null>>()

  for (const literal of literals) {
    let value = literalValue(literal)
    let modifier = ""
    if (typeof value === "string") {
      if (op === ":" && !/[*?]/.test(value)) {
        // An unwildcarded ":" matches anywhere in the value.
        modifier = "|contains"
      } else if (op === ":") {
        const split = fromWildcard(value)
        modifier = split.modifier
        value = split.value
      }
      if (pathField && !value.includes("\\")) {
        if (modifier === "") {
          modifier = "|endswith"
          value = `\\${value}`
        } else if (modifier === "|startswith") {
          modifier = "|contains"
          value = `\\${value}`
        }
      }
    }
    const key = `${sigmaField}${modifier}`
    grouped.set(key, [...(grouped.get(key) || []), value])
  }

  return Array.from(grouped, ([key, values]) => ({ [key]: values.length === 1 ? values[0] : values }))
}

class SigmaBuilder {
  readonly selections: Record<string, SigmaSelection> = {}
  private counter = 0

  private add(selection: SigmaSelection): string {
    this.counter++
    const name = this.counter === 1 ? "selection" : `selection_${this.counter}`
    this.selections[name] = selection
    return name
  }

  build(expr: Expr): string {
    switch (expr.type) {
      case "and": {
        // Conditions on different fields share one selection, as in hand-written Sigma.
        const merged: SigmaSelection = {}
        const parts: string[] = []
        for (const item of expr.items) {
          const single = this.toSelection(item)
          const [key] = single ? Object.keys(single) : []
          if (single && !(key in merged)) Object.assign(merged, single)
          else parts.push(this.build(item))
        }
        if (Object.keys(merged).length > 0) parts.unshift(this.add(merged))
        return parts.length === 1 ? parts[0] : `(${parts.join(" and ")})`
      }
      case "or":
        return `(${expr.items.map((item) => this.build(item)).join(" or ")})`
      case "not":
        return `not ${this.build(expr.item)}`
      case "scoped":
        throw new SigmaCompileError("A Sigma rule covers one event category. Split this query into one rule per category.")
      case "constant":
        throw new SigmaCompileError(`"${expr.text}" has no Sigma equivalent.`)
      default: {
        const negated = (expr.type === "compare" && expr.op === "!=") || (expr.type === "list" && expr.negated)
        const selections = this.predicateSelections(expr)
        const names = selections.map((selection) => this.add(selection))
        const joined = names.length === 1 ? names[0] : `(${names.join(" or ")})`
        return negated ? `not ${joined}` : joined
      }
    }
  }

  private toSelection(expr: Expr): SigmaSelection | null {
    if (expr.type !== "compare" && expr.type !== "list" && expr.type !== "regex" && expr.type !== "cidr") return null
    if (expr.type === "compare" && expr.op === "!=") return null
    if (expr.type === "list" && expr.negated) return null
    const selections = this.predicateSelections(expr)
    return selections.length === 1 ? selections[0] : null
  }

  private predicateSelections(
    expr: Extract<Expr, { type: "compare" | "list" | "regex" | "cidr" }>,
  ): SigmaSelection[] {
    const sigmaField = ECS_TO_SIGMA_FIELD[expr.field] || expr.field
    const unwrap = (values: string[]) => (values.length === 1 ? values[0] : values)
    if (expr.type === "regex") return [{ [`${sigmaField}|re`]: unwrap(expr.patterns) }]
    if (expr.type === "cidr") return [{ [`${sigmaField}|cidr`]: unwrap(expr.ranges) }]
    if (expr.type === "list") return toSigmaSelections(expr.field, expr.op, expr.values)

    const numeric = { ">": "gt", ">=": "gte", "<": "lt", "<=": "lte" }[expr.op as string]
    if (numeric) {
      if (expr.value.kind !== "number") {
        throw new SigmaCompileError(`Sigma cannot compare two fields ("${expr.text}").`)
      }
      return [{ [`${sigmaField}|${numeric}`]: expr.value.value }]
    }
    return toSigmaSelections(expr.field, expr.op, [expr.value])
  }
}

const CATEGORY_TO_LOGSOURCE: Record<string, NonNullable<SigmaDocument["logsource"]>> = {
  process: { category: "process_creation", product: "windows" },
  network: { category: "network_connection", product: "windows" },
  registry: { category: "registry_set", product: "windows" },
  file: { category: "file_event", product: "windows" },
  library: { category: "image_load", product: "windows" },
  dns: { category: "dns_query", product: "windows" },
  authentication: { category: "authentication" },
  sysmon: { product: "windows", service: "sysmon" },
  security: { product: "windows", service: "security" },
  any: { product: "windows" },
}

export function compileElkToSigma(
  elkQuery: string,
  meta?: { title?: string; aptId?: string; phaseId?: string },
): ConversionResult {
  const validation = validateElkQuery(elkQuery)
  const failure = (errors: string[]): ConversionResult => ({
    success: false,
    output: "",
    errors,
    warnings: validation.warnings,
    mitreTechniques: validation.extractedTechniques,
  })
  if (!validation.valid) return failure(validation.errors)

  const parsed = parseQuery(elkQuery)
  if (parsed.type === "sequence") {
    return failure(["Sequences correlate several events and cannot be written as a single Sigma rule."])
  }
  const logsource = CATEGORY_TO_LOGSOURCE[parsed.category]
  if (!logsource) return failure([`Event category "${parsed.category}" has no Sigma log source.`])

  const builder = new SigmaBuilder()
  let condition: string
  try {
    condition = builder.build(parsed.where).replace(/^\((.*)\)$/, (whole, inner: string) =>
      isWrapped(whole) ? inner : whole,
    )
  } catch (err) {
    if (err instanceof SigmaCompileError) return failure([err.message])
    throw err
  }

  const tags: string[] = []
  if (meta?.phaseId) tags.push(`attack.${meta.phaseId.replace("-cleanup", "")}`)
  const group = meta?.aptId && Object.entries(ATTACK_GROUPS).find(([, apt]) => apt === meta.aptId)?.[0]
  if (group) tags.push(`attack.${group}`)
  for (const t of validation.extractedTechniques) tags.push(`attack.${t.toLowerCase()}`)

  const today = new Date().toISOString().split("T")[0]
  const sigmaDoc: SigmaDocument = {
    title: meta?.title || `Converted ${parsed.category.toUpperCase()} Detection Rule`,
    id: crypto.randomUUID(),
    status: "experimental",
    description: `Compiled from ELK query${meta?.aptId ? ` for ${meta.aptId.toUpperCase()}` : ""}`,
    author: "APT Sentinel Compiler",
    date: today,
    modified: today,
    ...(tags.length > 0 ? { tags } : {}),
    logsource,
    detection: { ...builder.selections, condition },
    level: "medium",
  }

  return {
    success: true,
    output: yaml.dump(sigmaDoc, { lineWidth: 120 }),
    errors: [],
    warnings: validation.warnings,
    mitreTechniques: validation.extractedTechniques,
    title: sigmaDoc.title,
    description: sigmaDoc.description,
    level: "medium",
  }
}

/** True when the first "(" is closed by the final ")". */
function isWrapped(text: string): boolean {
  let depth = 0
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "(") depth++
    if (text[i] === ")" && --depth === 0) return i === text.length - 1
  }
  return false
}

/** MITRE ATT&CK group IDs, as used in Sigma `attack.gXXXX` tags. */
const ATTACK_GROUPS: Record<string, AptId> = {
  g0016: "apt29",
  g0007: "apt28",
  g0045: "apt10",
  g1017: "volt-typhoon",
  g0049: "oilrig",
}

const TACTIC_TO_PHASE: Record<string, PhaseId> = {
  reconnaissance: "reconnaissance",
  "initial-access": "initial-access",
  execution: "execution",
  persistence: "persistence",
  "privilege-escalation": "privilege-escalation",
  "lateral-movement": "lateral-movement",
  discovery: "discovery",
  exfiltration: "exfiltration",
  impact: "impact-cleanup",
}

/** Reads the lifecycle phase and actor from Sigma's `attack.*` tags. */
export function attributionFromTags(tags?: string[]): { phaseId?: PhaseId; aptId?: AptId } {
  const names = (Array.isArray(tags) ? tags : [])
    .map((tag) => String(tag).toLowerCase())
    .filter((tag) => tag.startsWith("attack."))
    // SigmaHQ moved from attack.initial_access to attack.initial-access.
    .map((tag) => tag.slice("attack.".length).replace(/_/g, "-"))
  return {
    phaseId: names.map((name) => TACTIC_TO_PHASE[name]).find(Boolean),
    aptId: names.map((name) => ATTACK_GROUPS[name]).find(Boolean),
  }
}

export function parseSigmaDocument(sigmaYaml: string): SigmaDocument {
  return (yaml.load(sigmaYaml) || {}) as SigmaDocument
}
