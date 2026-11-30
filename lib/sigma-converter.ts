import yaml from "js-yaml"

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
  LogonId: "winlog.event_data.SubjectLogonId",
  IntegrityLevel: "winlog.event_data.IntegrityLevel",
  Hashes: "process.hash.sha256",
  sha256: "file.hash.sha256",
  md5: "file.hash.md5",
  SourceIp: "source.ip",
  SourceAddress: "source.ip",
  SourcePort: "source.port",
  DestinationIp: "destination.ip",
  DestinationAddress: "destination.ip",
  DestinationPort: "destination.port",
  DestinationHostname: "destination.domain",
  Initiated: "network.direction",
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
    "process.name": "Image",
    "process.parent.name": "ParentImage",
    "process.parent_name": "ParentImage",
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

function escapeEqlString(val: unknown): string {
  return String(val).replace(/\\/g, "\\\\").replace(/"/g, '\\"')
}

function formatPatternValue(raw: unknown, modifiers: string[]): string {
  const str = String(raw)
  if (modifiers.includes("contains")) {
    return `"*${escapeEqlString(str)}*"`
  }
  if (modifiers.includes("startswith")) {
    return `"${escapeEqlString(str)}*"`
  }
  if (modifiers.includes("endswith")) {
    return `"*${escapeEqlString(str)}"`
  }
  return `"${escapeEqlString(str)}"`
}

function compileFieldPredicate(fieldSpec: string, rawValue: unknown): string {
  const parts = fieldSpec.split("|")
  const sigmaField = parts[0]
  const modifiers = parts.slice(1).map((m) => m.toLowerCase())
  const ecsField = SIGMA_FIELD_TO_ECS[sigmaField] || sigmaField

  if (rawValue === null || rawValue === undefined) {
    return `${ecsField} == null`
  }

  const values = Array.isArray(rawValue) ? rawValue : [rawValue]

  if (modifiers.includes("re")) {
    const patterns = values.map((v) => `${ecsField} : /${String(v)}/`)
    return patterns.length > 1 ? `(${patterns.join(" or ")})` : patterns[0]
  }

  if (modifiers.includes("cidr")) {
    const cidrs = values.map((v) => `cidrmatch(${ecsField}, "${escapeEqlString(v)}")`)
    return cidrs.length > 1 ? `(${cidrs.join(" or ")})` : cidrs[0]
  }

  const hasWildcardModifier =
    modifiers.includes("contains") ||
    modifiers.includes("startswith") ||
    modifiers.includes("endswith")

  const allNumeric = values.every((v) => typeof v === "number")

  if (modifiers.includes("all")) {
    const clauses = values.map((v) => {
      if (allNumeric) return `${ecsField} == ${v}`
      const op = hasWildcardModifier || String(v).includes("*") ? ":" : "=="
      return `${ecsField} ${op} ${formatPatternValue(v, modifiers)}`
    })
    return clauses.length > 1 ? `(${clauses.join(" and ")})` : clauses[0]
  }

  if (values.length === 1) {
    const v = values[0]
    if (typeof v === "number") return `${ecsField} == ${v}`
    if (typeof v === "boolean") return `${ecsField} == ${v}`
    const op = hasWildcardModifier || String(v).includes("*") ? ":" : "=="
    return `${ecsField} ${op} ${formatPatternValue(v, modifiers)}`
  }

  if (allNumeric) {
    return `${ecsField} in (${values.join(", ")})`
  }

  const formatted = values.map((v) => formatPatternValue(v, modifiers))
  const op = hasWildcardModifier || values.some((v) => String(v).includes("*")) ? ":" : "in"
  return `${ecsField} ${op} (${formatted.join(", ")})`
}

function compileSelectionBlock(block: unknown): string {
  if (Array.isArray(block)) {
    const subClauses = block.map((item) => {
      if (typeof item === "object" && item !== null) {
        return compileSelectionBlock(item)
      }
      return `message : "*${escapeEqlString(item)}*"`
    })
    return subClauses.length > 1 ? `(${subClauses.join(" or ")})` : subClauses[0] || "true"
  }

  if (typeof block !== "object" || block === null) {
    return `message : "*${escapeEqlString(block)}*"`
  }

  const entries = Object.entries(block as Record<string, unknown>)
  if (entries.length === 0) return "true"

  const clauses = entries.map(([field, val]) => compileFieldPredicate(field, val))
  return clauses.length > 1 ? `(${clauses.join(" and ")})` : clauses[0]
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
    if (lower === "|" || lower.startsWith("count(") || lower.startsWith("near")) {
      errors.push(`Aggregation/pipe operator "${tok}" is not directly expressible in single-event EQL; omitted or simplified.`)
      break
    }

    const quantMatch = tok.match(/^(1|all)\s+of\s+(.+)$/i)
    if (quantMatch) {
      const quantifier = quantMatch[1].toLowerCase()
      const pattern = quantMatch[2]
      const matchedKeys =
        pattern.toLowerCase() === "them"
          ? selectionNames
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

  const extractedClauses: string[] = []
  if (doc.detection && typeof doc.detection === "object") {
    for (const [k, v] of Object.entries(doc.detection)) {
      if (k === "condition" || k === "timeframe") continue
      extractedClauses.push(`${k}: ${compileSelectionBlock(v)}`)
    }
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
    extractedClauses,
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
    compiledSelections[key] = compileSelectionBlock(val)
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
    if (err.includes("Aggregation/pipe")) warnings.push(err)
    else errors.push(err)
  }

  const extraFilters: string[] = []
  if (doc.logsource?.product === "windows" && eqlCategory === "any" && doc.logsource.service) {
    extraFilters.push(`event.provider : "*${escapeEqlString(doc.logsource.service)}*"`)
  }
  if (categoryKey === "ps_script" || categoryKey === "powershell") {
    extraFilters.push(`event.code in (4103, 4104)`)
  }

  const bodyExpr = [resolved.expression, ...extraFilters].filter(Boolean).join(" and ")
  const output = bodyExpr ? `${eqlCategory} where ${bodyExpr}` : `${eqlCategory} where true`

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
  const cleaned = query.replace(/^kql\s+/i, "").trim()
  const whereIdx = cleaned.toLowerCase().indexOf("where ")
  const body = whereIdx >= 0 ? cleaned.slice(whereIdx + 6) : cleaned
  return body
    .split(/\s+(?:and|or)\s+/i)
    .map((s) => s.trim().replace(/^\(+|\)+$/g, ""))
    .filter(Boolean)
}

export function validateElkQuery(query: string): RuleValidationResult {
  const errors: string[] = []
  const warnings: string[] = []
  const cleaned = query.replace(/^kql\s+/i, "").trim()

  if (!cleaned) {
    return {
      valid: false,
      errors: ["Query cannot be empty."],
      warnings: [],
      extractedTechniques: [],
      extractedClauses: [],
    }
  }

  // Check balanced parentheses
  let depth = 0
  let inQuotes = false
  let quoteChar = ""
  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i]
    const prev = i > 0 ? cleaned[i - 1] : ""
    if ((ch === '"' || ch === "'") && prev !== "\\") {
      if (!inQuotes) {
        inQuotes = true
        quoteChar = ch
      } else if (quoteChar === ch) {
        inQuotes = false
      }
    } else if (!inQuotes) {
      if (ch === "(") depth++
      if (ch === ")") depth--
      if (depth < 0) {
        errors.push("Unmatched closing parenthesis ')' in query.")
        break
      }
    }
  }
  if (inQuotes) errors.push(`Unterminated string literal (${quoteChar}) in query.`)
  if (depth > 0) errors.push("Unclosed opening parenthesis '(' in query.")

  const hasOperator = /(==|!=|<=|>=|<|>|:|\bin\b|\bwhere\b)/i.test(cleaned)
  if (!hasOperator) {
    errors.push("Query must contain a valid EQL/KQL comparison operator (==, :, in, where, >, <).")
  }

  const eqlHeaderMatch = cleaned.match(/^(process|network|registry|file|dns|sysmon|security|any|sequence|authentication|email)\b/i)
  if (!eqlHeaderMatch) {
    warnings.push("Query does not start with a standard EQL event category (e.g., process, network, registry, file, sequence); treated as raw KQL filter.")
  }

  const extractedClauses = extractElkClauses(cleaned)
  if (extractedClauses.length === 0) {
    errors.push("No filter clauses found in query.")
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
    extractedTechniques: extractMitreTechniquesFromText(cleaned),
    extractedClauses,
  }
}

export function compileElkToSigma(elkQuery: string, meta?: { title?: string; aptId?: string; phaseId?: string }): ConversionResult {
  const validation = validateElkQuery(elkQuery)
  if (!validation.valid) {
    return {
      success: false,
      output: "",
      errors: validation.errors,
      warnings: validation.warnings,
      mitreTechniques: validation.extractedTechniques,
    }
  }

  const cleaned = elkQuery.replace(/^kql\s+/i, "").trim()
  const catMatch = cleaned.match(/^(process|network|registry|file|dns|sysmon|security|any)\s+where\s+([\s\S]+)$/i)
  const category = catMatch ? catMatch[1].toLowerCase() : "process"
  const body = catMatch ? catMatch[2] : cleaned

  const categoryToLogsource: Record<string, { category?: string; product: string; service?: string }> = {
    process: { category: "process_creation", product: "windows" },
    network: { category: "network_connection", product: "windows" },
    registry: { category: "registry_set", product: "windows" },
    file: { category: "file_event", product: "windows" },
    dns: { category: "dns_query", product: "windows" },
    sysmon: { product: "windows", service: "sysmon" },
    security: { product: "windows", service: "security" },
    any: { category: "ps_script", product: "windows" },
  }

  const selection: Record<string, unknown> = {}
  const filter: Record<string, unknown> = {}

  const rawClauses = body
    .split(/\s+and\s+/i)
    .map((c) => c.trim())
    .filter(Boolean)

  for (const rawClause of rawClauses) {
    const isNegated = /^not\s+/i.test(rawClause)
    const clause = rawClause.replace(/^not\s+/i, "").replace(/^\(+|\)+$/g, "").trim()
    const target = isNegated ? filter : selection

    const inMatch = clause.match(/^([\w.]+)\s+in\s+\(([^)]+)\)$/i)
    if (inMatch) {
      const sigmaField = ECS_TO_SIGMA_FIELD[inMatch[1]] || inMatch[1]
      const vals = inMatch[2]
        .split(",")
        .map((v) => v.trim().replace(/^["']|["']$/g, ""))
        .map((v) => (/^\d+$/.test(v) ? Number(v) : v))
      target[sigmaField] = vals
      continue
    }

    const colonListMatch = clause.match(/^([\w.]+)\s*:\s*\(([^)]+)\)$/i)
    if (colonListMatch) {
      const sigmaField = ECS_TO_SIGMA_FIELD[colonListMatch[1]] || colonListMatch[1]
      const vals = colonListMatch[2].split(",").map((v) => v.trim().replace(/^["']|["']$/g, ""))
      const cleanVals = vals.map((v) => v.replace(/^\*|\*$/g, ""))
      const allContains = vals.every((v) => v.startsWith("*") && v.endsWith("*"))
      const key = allContains ? `${sigmaField}|contains` : sigmaField
      target[key] = cleanVals
      continue
    }

    const predMatch = clause.match(/^([\w.]+)\s*(==|!=|:)\s*(.+)$/)
    if (predMatch) {
      const [, field, op, rawVal] = predMatch
      const sigmaField = ECS_TO_SIGMA_FIELD[field] || field
      const unquoted = rawVal.trim().replace(/^["']|["']$/g, "")
      const dest = op === "!=" ? filter : target
      if (unquoted.startsWith("*") && unquoted.endsWith("*") && unquoted.length > 2) {
        dest[`${sigmaField}|contains`] = unquoted.slice(1, -1)
      } else if (unquoted.endsWith("*") && !unquoted.startsWith("*")) {
        dest[`${sigmaField}|startswith`] = unquoted.slice(0, -1)
      } else if (unquoted.startsWith("*") && !unquoted.endsWith("*")) {
        dest[`${sigmaField}|endswith`] = unquoted.slice(1)
      } else {
        dest[sigmaField] = /^\d+$/.test(unquoted) ? Number(unquoted) : unquoted
      }
    }
  }

  if (Object.keys(selection).length === 0) {
    selection.CommandLine = "*"
    validation.warnings.push("Some complex clauses could not be mapped 1:1 and were generalized in Sigma detection.")
  }

  const detection: Record<string, unknown> = { selection }
  if (Object.keys(filter).length > 0) {
    detection.filter = filter
    detection.condition = "selection and not filter"
  } else {
    detection.condition = "selection"
  }

  const tags: string[] = []
  if (meta?.phaseId) tags.push(`attack.${meta.phaseId.replace("-cleanup", "")}`)
  for (const t of validation.extractedTechniques) {
    tags.push(`attack.${t.toLowerCase()}`)
  }

  const today = new Date().toISOString().split("T")[0]
  const sigmaDoc: SigmaDocument = {
    title: meta?.title || `Converted ${category.toUpperCase()} Detection Rule`,
    id: crypto.randomUUID(),
    status: "experimental",
    description: `Compiled from ELK query${meta?.aptId ? ` for ${meta.aptId.toUpperCase()}` : ""}`,
    author: "APT Sentinel Compiler",
    date: today,
    modified: today,
    ...(tags.length > 0 ? { tags } : {}),
    logsource: categoryToLogsource[category] || { category: "process_creation", product: "windows" },
    detection,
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
