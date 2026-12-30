import { isPrivateIp } from "./eql"
import type { TelemetryEvent } from "./types"

/** Reads `a.b.c` from an object that may be nested, flattened, or a mix of both. */
export function lookupPath(source: unknown, path: string): unknown {
  if (!source || typeof source !== "object") return undefined
  const record = source as Record<string, unknown>
  if (path in record) return record[path]
  for (let dot = path.indexOf("."); dot > 0; dot = path.indexOf(".", dot + 1)) {
    const head = path.slice(0, dot)
    if (head in record) {
      const found = lookupPath(record[head], path.slice(dot + 1))
      if (found !== undefined) return found
    }
  }
  return undefined
}

export function baseName(path: string): string {
  return path.split(/[\\/]/).pop() || path
}

/** A bare process name still has to satisfy path patterns such as `*\cmd.exe`. */
function executablePaths(path?: string, name?: string): unknown[] {
  if (path) return [path]
  if (!name) return []
  return [/[\\/]/.test(name) ? name : `\\${name}`]
}

/** Matches both `DOMAIN\user` and `user`. */
function accountNames(user?: string): unknown[] {
  return user && user.includes("\\") ? [user, baseName(user)] : [user]
}

function eventCodes(e: TelemetryEvent): unknown[] {
  // Rules written for Sysmon use event.code 1 for process creation. Windows
  // Security records the same activity as 4688, and EDR exports omit the code.
  const isProcessStart =
    e.category === "process" &&
    (e.eventCode === 4688 || (e.eventCode === undefined && !/end|stop|terminat/i.test(e.eventAction || "")))
  return isProcessStart ? [e.eventCode, 1] : [e.eventCode]
}

function directions(e: TelemetryEvent): unknown[] {
  if (e.direction === "outbound") return ["outbound", "egress"]
  if (e.direction === "inbound") return ["inbound", "ingress"]
  return []
}

const processName = (e: TelemetryEvent) => [e.processName ? baseName(e.processName) : e.imagePath && baseName(e.imagePath)]
const parentName = (e: TelemetryEvent) => [
  e.parentProcessName ? baseName(e.parentProcessName) : e.parentImagePath && baseName(e.parentImagePath),
]
const isInternal = (flag?: boolean, ip?: string) => [flag ?? (ip ? isPrivateIp(ip) : undefined)]

const FIELD_READERS: Record<string, (e: TelemetryEvent) => unknown[]> = {
  "event.code": eventCodes,
  "event.provider": (e) => [e.eventProvider],
  "event.action": (e) => [e.eventAction],
  "event.category": (e) => [e.category],
  "event.type": (e) => (e.category === "network" ? ["connection", e.eventAction] : [e.eventAction ?? e.category]),
  "process.name": processName,
  "process.executable": (e) => executablePaths(e.imagePath, e.processName),
  "process.command_line": (e) => [e.commandLine],
  "process.parent.name": parentName,
  "process.parent_name": parentName,
  "parent.process.name": parentName,
  "process.parent.executable": (e) => executablePaths(e.parentImagePath, e.parentProcessName),
  "process.parent.command_line": (e) => [e.parentCommandLine],
  "process.hash.sha256": (e) => [e.fileHash],
  "process.hash.sha1": (e) => [e.fileHash],
  "process.hash.md5": (e) => [e.fileHash],
  "file.hash.sha256": (e) => [e.fileHash],
  "file.hash.sha1": (e) => [e.fileHash],
  "file.hash.md5": (e) => [e.fileHash],
  "user.id": (e) => accountNames(e.userId),
  "user.name": (e) => accountNames(e.userId),
  "winlog.event_data.targetusername": (e) => accountNames(e.userId),
  "source.ip": (e) => [e.sourceIp],
  "source.port": (e) => [e.sourcePort],
  "source.internal": (e) => isInternal(e.sourceInternal, e.sourceIp),
  "destination.ip": (e) => [e.destinationIp],
  "destination.port": (e) => [e.destinationPort],
  "destination.domain": (e) => [e.destinationDomain],
  "destination.internal": (e) => isInternal(e.destinationInternal, e.destinationIp),
  "dns.question.name": (e) => [e.destinationDomain],
  "url.full": (e) => [e.url],
  "url.original": (e) => [e.url],
  "network.direction": directions,
  direction: directions,
  bytes_out: (e) => [e.bytesOut],
  bytes_in: (e) => [e.bytesIn],
  "source.bytes": (e) => [e.bytesOut],
  "destination.bytes": (e) => [e.bytesIn],
  "registry.path": (e) => [e.registryPath],
  targetobject: (e) => [e.registryPath],
  "registry.value_data": (e) => [e.registryValueData],
  "registry.data.strings": (e) => [e.registryValueData],
  "registry.action": (e) => [e.registryAction],
  "file.name": (e) => [e.fileName ?? (e.filePath && baseName(e.filePath))],
  "file.path": (e) => [e.filePath],
  "file.extension": (e) => [e.fileExtension],
  "attachment.name": (e) => [e.attachmentName],
  "attachment.macro_enabled": (e) => [e.macroEnabled],
  "winlog.event_data.logontype": (e) => [e.logonType],
  "winlog.event_data.taskname": (e) => [e.taskName],
  "winlog.event_data.imagepath": (e) => [e.imagePath],
  image: (e) => executablePaths(e.imagePath, e.processName),
  message: (e) => [e.message, e.commandLine],
  "powershell.file.script_block_text": (e) => [e.message, e.commandLine],
  "host.id": (e) => [e.deviceId],
  "host.name": (e) => [e.deviceId],
}

export function isKnownField(field: string): boolean {
  return field.toLowerCase() in FIELD_READERS
}

/** Every value an event has for a field. An empty array means the field is missing. */
export function readField(event: TelemetryEvent, field: string): Array<string | number | boolean> {
  const mapped = FIELD_READERS[field.toLowerCase()]?.(event) ?? []
  const values = mapped.filter((v) => v !== undefined && v !== null && v !== "")
  if (values.length === 0 && event.raw) {
    const eventData = field.match(/^winlog\.event_data\.(.+)$/i)?.[1]
    const raw =
      lookupPath(event.raw, field) ??
      (eventData && (lookupPath(event.raw, eventData) ?? lookupPath(event.raw, `EventData.${eventData}`)))
    values.push(...(Array.isArray(raw) ? raw : [raw]))
  }
  return values.filter(
    (v): v is string | number | boolean =>
      (typeof v === "string" && v !== "") || typeof v === "number" || typeof v === "boolean",
  )
}
