import { isPrivateIp } from "./eql"
import { baseName, lookupPath } from "./fields"
import { TELEMETRY_CATEGORIES, type TelemetryCategory, type TelemetryEvent } from "./types"

type StringKey = {
  [K in keyof TelemetryEvent]-?: NonNullable<TelemetryEvent[K]> extends string ? K : never
}[keyof TelemetryEvent]

/**
 * Where each field can be found, in order of preference: APT Sentinel's own
 * name, Elastic Common Schema, then raw Sysmon / Windows Security names.
 */
const STRING_FIELDS: Partial<Record<StringKey, string[]>> = {
  deviceId: ["deviceId", "host.name", "host.hostname", "host.id", "agent.hostname", "winlog.computer_name", "Computer", "ComputerName"],
  userId: ["userId", "user.name", "user.id", "TargetUserName", "SubjectUserName", "User"],
  eventProvider: ["eventProvider", "event.provider", "winlog.provider_name", "Provider_Name", "ProviderName", "SourceName"],
  eventAction: ["eventAction", "event.action"],
  imagePath: ["imagePath", "process.executable", "Image", "NewProcessName", "ImagePath", "ImageLoaded"],
  processName: ["processName", "process.name"],
  parentImagePath: ["parentImagePath", "process.parent.executable", "ParentImage"],
  parentProcessName: ["parentProcessName", "process.parent.name", "ParentProcessName"],
  parentCommandLine: ["parentCommandLine", "process.parent.command_line", "ParentCommandLine"],
  commandLine: ["commandLine", "process.command_line", "CommandLine", "ProcessCommandLine"],
  sourceIp: ["sourceIp", "source.ip", "SourceIp", "IpAddress"],
  destinationIp: ["destinationIp", "destination.ip", "DestinationIp"],
  destinationDomain: ["destinationDomain", "destination.domain", "dns.question.name", "url.domain", "DestinationHostname", "QueryName"],
  url: ["url.full", "url.original"],
  registryPath: ["registryPath", "registry.path", "TargetObject"],
  registryValueData: ["registryValueData", "registry.data.strings", "Details"],
  registryAction: ["registryAction", "registry.action"],
  filePath: ["filePath", "file.path", "TargetFilename"],
  fileName: ["fileName", "file.name"],
  fileExtension: ["fileExtension", "file.extension"],
  fileHash: ["fileHash", "process.hash.sha256", "file.hash.sha256", "process.hash.sha1", "file.hash.sha1", "process.hash.md5", "file.hash.md5"],
  attachmentName: ["attachmentName", "attachment.name", "email.attachments.file.name"],
  logonType: ["logonType", "winlog.event_data.LogonType", "LogonType"],
  taskName: ["taskName", "winlog.event_data.TaskName", "TaskName"],
  message: ["message", "powershell.file.script_block_text", "ScriptBlockText", "Message"],
}

const NUMBER_FIELDS = {
  eventCode: ["eventCode", "event.code", "winlog.event_id", "EventID", "EventId"],
  sourcePort: ["sourcePort", "source.port", "SourcePort"],
  destinationPort: ["destinationPort", "destination.port", "DestinationPort"],
  bytesOut: ["bytesOut", "source.bytes", "bytes_out"],
  bytesIn: ["bytesIn", "destination.bytes", "bytes_in"],
} as const

const BOOLEAN_FIELDS = {
  sourceInternal: ["sourceInternal"],
  destinationInternal: ["destinationInternal"],
  macroEnabled: ["macroEnabled", "attachment.macro_enabled"],
} as const

const SYSMON_CATEGORIES: Record<number, TelemetryCategory> = {
  1: "process",
  3: "network",
  5: "process",
  7: "library",
  8: "process",
  10: "process",
  11: "file",
  12: "registry",
  13: "registry",
  14: "registry",
  15: "file",
  22: "dns",
  23: "file",
  26: "file",
}

const WINDOWS_CATEGORIES: Record<number, TelemetryCategory> = {
  1102: "security",
  4103: "process",
  4104: "process",
  4624: "authentication",
  4625: "authentication",
  4634: "authentication",
  4648: "authentication",
  4657: "registry",
  4688: "process",
  4697: "security",
  4698: "security",
  4702: "security",
  5156: "network",
  7045: "security",
}

const ECS_CATEGORIES: Record<string, TelemetryCategory> = {
  iam: "security",
  configuration: "security",
  driver: "library",
  web: "network",
  session: "authentication",
}

const MAX_TEXT = 32_768

/** Looks in the document itself, then in the places Windows log shippers nest event data. */
function pick(source: Record<string, unknown>, paths: readonly string[]): unknown {
  for (const path of paths) {
    const value =
      lookupPath(source, path) ??
      (path.includes(".")
        ? undefined
        : (lookupPath(source, `winlog.event_data.${path}`) ??
          lookupPath(source, `EventData.${path}`) ??
          lookupPath(source, `Event.EventData.${path}`) ??
          lookupPath(source, `Event.System.${path}`)))
    const first = Array.isArray(value) ? value[0] : value
    if (first !== undefined && first !== null && first !== "" && first !== "-") return first
  }
  return undefined
}

function isCategory(value: unknown): value is TelemetryCategory {
  return TELEMETRY_CATEGORIES.includes(value as TelemetryCategory)
}

function deriveCategory(source: Record<string, unknown>, event: Partial<TelemetryEvent>): TelemetryCategory | null {
  const ecs = lookupPath(source, "event.category")
  for (const value of Array.isArray(ecs) ? ecs : [ecs]) {
    const name = String(value).toLowerCase()
    if (isCategory(name)) return name
    if (ECS_CATEGORIES[name]) return ECS_CATEGORIES[name]
  }

  if (event.eventCode !== undefined) {
    const isSysmon = /sysmon/i.test(`${event.eventProvider || ""} ${pick(source, ["winlog.channel", "Channel"]) || ""}`)
    const byCode = WINDOWS_CATEGORIES[event.eventCode] ?? SYSMON_CATEGORIES[event.eventCode]
    if (isSysmon) return SYSMON_CATEGORIES[event.eventCode] ?? "sysmon"
    if (byCode) return byCode
  }

  if (event.attachmentName) return "email"
  if (event.registryPath) return "registry"
  if (event.commandLine || event.processName || event.imagePath) return "process"
  if (event.destinationIp || event.sourceIp || event.url) return "network"
  if (event.destinationDomain) return "dns"
  if (event.fileName || event.filePath) return "file"
  return event.eventCode === undefined ? null : "security"
}

function hashFromSysmon(source: Record<string, unknown>): string | undefined {
  const hashes = pick(source, ["Hashes"])
  if (typeof hashes !== "string") return undefined
  for (const algorithm of ["SHA256", "SHA1", "MD5"]) {
    const match = hashes.match(new RegExp(`${algorithm}=([0-9a-f]+)`, "i"))
    if (match) return match[1]
  }
  return undefined
}

function toBoolean(value: unknown): boolean | undefined {
  if (typeof value === "boolean") return value
  if (value === "true") return true
  if (value === "false") return false
  return undefined
}

export type NormalizeResult = { event: TelemetryEvent; error?: never } | { event?: never; error: string }

/**
 * Accepts an event in APT Sentinel's own shape, an Elastic (ECS / Winlogbeat)
 * document or search hit, or a raw Sysmon record, and returns one common shape.
 */
export function normalizeEvent(input: unknown): NormalizeResult {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return { error: "must be a JSON object" }
  }
  const outer = input as Record<string, unknown>
  const inner = outer._source ?? outer.source
  const isHit = inner !== null && typeof inner === "object" && ("_source" in outer || "index" in outer)
  const source = (isHit ? inner : outer) as Record<string, unknown>

  const fields: Partial<TelemetryEvent> = {}
  for (const [key, paths] of Object.entries(STRING_FIELDS) as Array<[StringKey, string[]]>) {
    const value = pick(source, paths)
    if (value === undefined) continue
    if (typeof value === "object") return { error: `field "${key}" must be text` }
    Object.assign(fields, { [key]: String(value).slice(0, MAX_TEXT) })
  }
  for (const [key, paths] of Object.entries(NUMBER_FIELDS)) {
    const value = pick(source, paths)
    if (value === undefined) continue
    const number = typeof value === "object" ? NaN : Number(value)
    if (!Number.isFinite(number)) return { error: `field "${key}" must be a number` }
    Object.assign(fields, { [key]: number })
  }
  for (const [key, paths] of Object.entries(BOOLEAN_FIELDS)) {
    const value = toBoolean(pick(source, paths))
    if (value !== undefined) Object.assign(fields, { [key]: value })
  }

  // ECS has an object here, and APT Sentinel's own shape has text.
  if (typeof source.url === "string" && source.url) fields.url = source.url.slice(0, MAX_TEXT)

  if (Object.keys(fields).every((key) => key === "deviceId" || key === "userId")) {
    return { error: "has no recognizable telemetry fields" }
  }

  const declared = typeof source.category === "string" ? source.category.toLowerCase() : undefined
  if (declared && !isCategory(declared)) {
    return { error: `has unknown category "${source.category}" (use one of: ${TELEMETRY_CATEGORIES.join(", ")})` }
  }
  const category = (declared as TelemetryCategory | undefined) ?? deriveCategory(source, fields)
  if (!category) return { error: 'needs a "category"' }

  const rawTimestamp = pick(source, ["timestamp", "@timestamp", "UtcTime", "TimeCreated"])
  let timestamp = new Date().toISOString()
  if (rawTimestamp !== undefined) {
    // Sysmon's UtcTime is "2026-01-15 10:30:00.000" with no zone marker.
    const text = String(rawTimestamp).replace(/^(\d{4}-\d\d-\d\d) (\d\d:\d\d:\d\d(?:\.\d+)?)$/, "$1T$2Z")
    const parsed = Date.parse(typeof rawTimestamp === "number" ? new Date(rawTimestamp).toISOString() : text)
    if (Number.isNaN(parsed)) return { error: `has an invalid timestamp "${rawTimestamp}"` }
    timestamp = new Date(parsed).toISOString()
  }

  fields.fileHash ??= hashFromSysmon(source)
  if (!fields.processName && fields.imagePath && category !== "library") fields.processName = baseName(fields.imagePath)
  // Windows Security events put a full path in ParentProcessName.
  if (fields.parentProcessName && /[\\/]/.test(fields.parentProcessName)) {
    fields.parentImagePath ??= fields.parentProcessName
    fields.parentProcessName = baseName(fields.parentProcessName)
  }
  if (!fields.parentProcessName && fields.parentImagePath) fields.parentProcessName = baseName(fields.parentImagePath)
  if (!fields.fileName && fields.filePath) fields.fileName = baseName(fields.filePath)
  if (!fields.fileExtension && fields.fileName?.includes(".")) fields.fileExtension = fields.fileName.split(".").pop()
  if (fields.sourceInternal === undefined && fields.sourceIp) fields.sourceInternal = isPrivateIp(fields.sourceIp)
  if (fields.destinationInternal === undefined && fields.destinationIp) {
    fields.destinationInternal = isPrivateIp(fields.destinationIp)
  }

  const direction = String(pick(source, ["direction", "network.direction"]) ?? "").toLowerCase()
  if (/^(outbound|egress)$/.test(direction)) fields.direction = "outbound"
  else if (/^(inbound|ingress)$/.test(direction)) fields.direction = "inbound"
  else if (fields.sourceInternal && fields.destinationInternal === false) fields.direction = "outbound"
  else if (fields.sourceInternal === false && fields.destinationInternal) fields.direction = "inbound"

  const id = (isHit && (outer._id ?? outer.id)) || source.id || lookupPath(source, "event.id")
  const isNative = "deviceId" in source || declared !== undefined
  const raw = isNative ? source.raw : source

  return {
    event: {
      ...fields,
      id: typeof id === "string" || typeof id === "number" ? String(id).slice(0, 200) : `evt-${crypto.randomUUID()}`,
      timestamp,
      category,
      deviceId: fields.deviceId || "UNKNOWN-HOST",
      ...(raw && typeof raw === "object" ? { raw: raw as Record<string, unknown> } : {}),
    },
  }
}
