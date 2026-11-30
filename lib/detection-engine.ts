import type { IntelIndicator, StoredRule, TelemetryEvent } from "./types"

function getEventField(event: TelemetryEvent, field: string): unknown {
  const f = field.toLowerCase()
  switch (f) {
    case "event.code":
      return event.eventCode
    case "event.provider":
      return event.eventProvider
    case "event.action":
      return event.eventAction
    case "event.type":
      return event.category === "network" ? "connection" : event.eventAction || event.category
    case "process.name":
      return event.processName
    case "process.executable":
      return event.imagePath || event.processName
    case "process.parent.name":
    case "parent.process.name":
    case "process.parent_name":
      return event.parentProcessName
    case "process.command_line":
      return event.commandLine
    case "user.id":
    case "user.name":
    case "winlog.event_data.targetusername":
      return event.userId
    case "source.ip":
      return event.sourceIp
    case "destination.ip":
      return event.destinationIp
    case "destination.domain":
      return event.destinationDomain
    case "destination.port":
      return event.destinationPort
    case "source.internal":
      return event.sourceInternal
    case "destination.internal":
      return event.destinationInternal
    case "bytes_out":
      return event.bytesOut
    case "bytes_in":
      return event.bytesIn
    case "registry.path":
    case "targetobject":
      return event.registryPath
    case "registry.value_data":
    case "registry.data.strings":
      return event.registryValueData
    case "registry.action":
      return event.registryAction
    case "file.name":
      return event.fileName
    case "file.path":
      return event.filePath
    case "file.extension":
      return event.fileExtension
    case "attachment.name":
      return event.attachmentName
    case "attachment.macro_enabled":
      return event.macroEnabled
    case "winlog.event_data.logontype":
      return event.logonType
    case "winlog.event_data.taskname":
      return event.taskName
    case "winlog.event_data.imagepath":
    case "image":
      return event.imagePath || event.processName
    case "message":
    case "powershell.file.script_block_text":
      return event.message || event.commandLine
    case "host.id":
      return event.deviceId
    default:
      return event.raw?.[field]
  }
}

function wildcardToRegex(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")
  return new RegExp(`^${escaped}$`, "i")
}

function matchesPattern(actual: unknown, pattern: string, exact = false): boolean {
  if (actual === undefined || actual === null) return false
  const actualStr = String(actual)
  if (!exact && pattern.includes("*")) {
    return wildcardToRegex(pattern).test(actualStr)
  }
  if (!exact) {
    return actualStr.toLowerCase().includes(pattern.toLowerCase())
  }
  return actualStr.toLowerCase() === pattern.toLowerCase()
}

function parseValueList(rawList: string): string[] {
  const items: string[] = []
  let current = ""
  let inQuotes = false
  let quoteChar = ""
  for (let i = 0; i < rawList.length; i++) {
    const ch = rawList[i]
    if ((ch === '"' || ch === "'") && rawList[i - 1] !== "\\") {
      if (!inQuotes) {
        inQuotes = true
        quoteChar = ch
      } else if (quoteChar === ch) {
        inQuotes = false
      }
      continue
    }
    if (ch === "," && !inQuotes) {
      if (current.trim()) items.push(current.trim())
      current = ""
      continue
    }
    current += ch
  }
  if (current.trim()) items.push(current.trim())
  return items
}

function evaluateClause(
  rawClause: string,
  event: TelemetryEvent,
): { matched: boolean; clauseLabel: string } {
  let clause = rawClause.trim().replace(/^\(+|\)+$/g, "").trim()
  let negated = false
  if (/^not\s+/i.test(clause)) {
    negated = true
    clause = clause.replace(/^not\s+/i, "").replace(/^\(+|\)+$/g, "").trim()
  }

  let matched = false

  // field in (...) or field not in (...)
  const notInMatch = clause.match(/^([\w.]+)\s+not\s+in\s+\(([^)]+)\)$/i)
  if (notInMatch) {
    const val = getEventField(event, notInMatch[1])
    const items = parseValueList(notInMatch[2])
    matched = val === undefined ? false : !items.some((item) => matchesPattern(val, item, true))
    return { matched: negated ? !matched : matched, clauseLabel: rawClause.trim() }
  }

  const inMatch = clause.match(/^([\w.]+)\s+in\s+\(([^)]+)\)$/i)
  if (inMatch) {
    const val = getEventField(event, inMatch[1])
    const items = parseValueList(inMatch[2])
    matched = items.some((item) => matchesPattern(val, item, true))
    return { matched: negated ? !matched : matched, clauseLabel: rawClause.trim() }
  }

  // field : (...)
  const colonListMatch = clause.match(/^([\w.]+)\s*:\s*\(([^)]+)\)$/)
  if (colonListMatch) {
    const val = getEventField(event, colonListMatch[1])
    const items = parseValueList(colonListMatch[2])
    matched = items.some((item) => matchesPattern(val, item, false))
    return { matched: negated ? !matched : matched, clauseLabel: rawClause.trim() }
  }

  // numeric comparison: bytes_out > 1000000 or bytes_out > bytes_in
  const numMatch = clause.match(/^([\w.]+)\s*(>=|<=|>|<)\s*([\w.]+)$/)
  if (numMatch) {
    const left = Number(getEventField(event, numMatch[1]))
    const rightRaw = /^\d+(\.\d+)?$/.test(numMatch[3])
      ? Number(numMatch[3])
      : Number(getEventField(event, numMatch[3]))
    if (!Number.isNaN(left) && !Number.isNaN(rightRaw)) {
      if (numMatch[2] === ">") matched = left > rightRaw
      if (numMatch[2] === "<") matched = left < rightRaw
      if (numMatch[2] === ">=") matched = left >= rightRaw
      if (numMatch[2] === "<=") matched = left <= rightRaw
    }
    return { matched: negated ? !matched : matched, clauseLabel: rawClause.trim() }
  }

  // field == val / != val / : val
  const predMatch = clause.match(/^([\w.]+)\s*(==|!=|:)\s*(.+)$/)
  if (predMatch) {
    const [, field, op, rawTarget] = predMatch
    const actual = getEventField(event, field)
    const target = rawTarget.trim().replace(/^["']|["']$/g, "")
    if (op === "==") {
      matched = target === "true" || target === "false"
        ? String(actual).toLowerCase() === target
        : matchesPattern(actual, target, true)
    } else if (op === "!=") {
      matched = actual !== undefined && !matchesPattern(actual, target, true)
    } else if (op === ":") {
      matched = matchesPattern(actual, target, false)
    }
  }

  return {
    matched: negated ? !matched : matched,
    clauseLabel: rawClause.trim(),
  }
}

function categoryMatches(ruleHeader: string, event: TelemetryEvent): boolean {
  const h = ruleHeader.toLowerCase()
  if (h === "any" || h === "sequence") return true
  if (h === event.category) return true
  if (h === "sysmon" && (event.category === "process" || event.category === "registry" || event.category === "network" || event.category === "file")) {
    return true
  }
  if (h === "security" && (event.category === "security" || event.category === "authentication" || event.category === "process")) {
    return true
  }
  return false
}

export function evaluateRuleAgainstEvent(
  rule: StoredRule,
  event: TelemetryEvent,
  intelIndicators: IntelIndicator[],
): {
  matched: boolean
  confidence: number
  matchedClauses: string[]
  matchedIntel: IntelIndicator[]
} {
  const cleaned = rule.elkQuery.replace(/^kql\s+/i, "").trim()
  if (!cleaned) {
    return { matched: false, confidence: 0, matchedClauses: [], matchedIntel: [] }
  }

  // Handle sequence rules by checking each bracketed stage; match if the event satisfies at least the final/primary stage
  let body = cleaned
  let header = "any"

  if (/^sequence\b/i.test(cleaned)) {
    const stages = Array.from(cleaned.matchAll(/\[([\s\S]*?)\]/g)).map((m) => m[1].trim())
    if (stages.length === 0) {
      return { matched: false, confidence: 0, matchedClauses: [], matchedIntel: [] }
    }
    // Check if the event satisfies any stage (or all clauses of the most specific stage)
    for (const stage of stages.reverse()) {
      const m = stage.match(/^(\w+)\s+where\s+([\s\S]+)$/i)
      if (!m) continue
      const stageRule: StoredRule = { ...rule, elkQuery: stage }
      const res = evaluateRuleAgainstEvent(stageRule, event, intelIndicators)
      if (res.matched) return res
    }
    return { matched: false, confidence: 0, matchedClauses: [], matchedIntel: [] }
  }

  const whereMatch = cleaned.match(/^(\w+)\s+where\s+([\s\S]+)$/i)
  if (whereMatch) {
    header = whereMatch[1]
    body = whereMatch[2]
  }

  if (!categoryMatches(header, event)) {
    return { matched: false, confidence: 0, matchedClauses: [], matchedIntel: [] }
  }

  // Evaluate OR-separated groups where each group is AND-separated clauses
  const orBranches = body.split(/\s+or\s+/i).map((b) => b.trim()).filter(Boolean)
  let winningClauses: string[] = []
  let ruleMatched = false

  for (const branch of orBranches) {
    const andClauses = branch.split(/\s+and\s+/i).map((c) => c.trim()).filter(Boolean)
    if (andClauses.length === 0) continue

    const results = andClauses.map((c) => evaluateClause(c, event))
    if (results.every((r) => r.matched)) {
      ruleMatched = true
      winningClauses = results.map((r) => r.clauseLabel)
      break
    }
  }

  if (!ruleMatched) {
    return { matched: false, confidence: 0, matchedClauses: [], matchedIntel: [] }
  }

  // Correlate event values against pulled Threat Intel IOCs
  const eventBlob = [
    event.destinationIp,
    event.sourceIp,
    event.destinationDomain,
    event.commandLine,
    event.fileName,
    event.message,
  ]
    .filter(Boolean)
    .join(" ")
    .toLowerCase()

  const matchedIntel = intelIndicators.filter(
    (ioc) => ioc.value && eventBlob.includes(ioc.value.toLowerCase()),
  )

  const severityBase: Record<NonNullable<StoredRule["level"]>, number> = {
    critical: 84,
    high: 76,
    medium: 66,
    low: 54,
  }
  const base = severityBase[rule.level || "medium"]
  const clauseBonus = Math.min(16, winningClauses.length * 4)
  const intelBonus = matchedIntel.length > 0 ? 12 : 0
  const confidence = Math.max(15, Math.min(99, Math.round(base + clauseBonus + intelBonus + rule.confidenceModifier)))

  return {
    matched: true,
    confidence,
    matchedClauses: winningClauses,
    matchedIntel,
  }
}

export function getSampleTelemetryBatch(): TelemetryEvent[] {
  const now = Date.now()
  return [
    {
      id: `evt-${now}-1`,
      timestamp: new Date(now - 90_000).toISOString(),
      category: "process",
      deviceId: "WIN-WKSTN-14",
      userId: "j.smith",
      eventCode: 1,
      processName: "powershell.exe",
      parentProcessName: "winword.exe",
      commandLine: "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
      message: "Encoded PowerShell spawned by Microsoft Word",
    },
    {
      id: `evt-${now}-2`,
      timestamp: new Date(now - 60_000).toISOString(),
      category: "process",
      deviceId: "SRV-APP-03",
      userId: "svc_deploy",
      eventCode: 1,
      processName: "psexec.exe",
      parentProcessName: "cmd.exe",
      commandLine: "psexec.exe \\\\targethost -u DOMAIN\\user -p Pass123! cmd.exe",
      message: "Remote execution attempt via PsExec",
    },
    {
      id: `evt-${now}-3`,
      timestamp: new Date(now - 35_000).toISOString(),
      category: "registry",
      deviceId: "WIN-DC02",
      userId: "SYSTEM",
      eventCode: 13,
      registryPath: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WMI\\Subscription\\Filter",
      registryAction: "modified",
      registryValueData: "C:\\ProgramData\\updater.exe",
      message: "WMI Event Subscription registry modification",
    },
    {
      id: `evt-${now}-4`,
      timestamp: new Date(now - 15_000).toISOString(),
      category: "network",
      deviceId: "OT-GW-01",
      sourceIp: "192.168.10.42",
      destinationIp: "1.2.3.4",
      destinationDomain: "c2.vt-c2.net",
      destinationPort: 443,
      sourceInternal: true,
      destinationInternal: false,
      bytesOut: 2_450_000,
      bytesIn: 18_400,
      message: "High-volume outbound C2 transfer detected",
    },
  ]
}
