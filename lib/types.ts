import type { AptId, PhaseId } from "./data"

export type UserRole = "analyst" | "admin"

export interface UserRecord {
  id: string
  email: string
  name: string
  role: UserRole
  passwordHash: string
  /** Set while a seeded account still has its public development password. */
  usesDefaultPassword?: boolean
  /** Sessions issued before this moment are no longer valid. */
  passwordChangedAt?: string
  /** Detections up to this moment have been seen in the notification list. */
  notificationsSeenAt?: string
  createdAt: string
}

export interface SessionPayload {
  sub: string
  email: string
  name: string
  role: UserRole
  iat: number
  exp: number
}

export type RuleFormat = "elk" | "sigma"
export type RuleSource = "builtin" | "github-sigma" | "manual"
export type RuleStatus = "active" | "deprecated"

export interface StoredRule {
  id: string
  title: string
  description?: string
  aptId?: AptId | ""
  phaseId?: PhaseId | ""
  format: RuleFormat
  elkQuery: string
  sigmaYaml?: string
  source: RuleSource
  sourceRef?: string
  /** Git blob SHA of the synced file, used to skip unchanged rules. */
  sourceSha?: string
  status: RuleStatus
  level?: "low" | "medium" | "high" | "critical"
  mitreTechniques: string[]
  confidenceModifier: number
  author: string
  createdAt: string
  updatedAt: string
}

export type DetectionStatus = "Active" | "Investigating" | "Resolved" | "False Positive"

export interface RagCitation {
  sourceType: "rule_clause" | "mitre_technique" | "apt_profile" | "threat_intel" | "playbook"
  label: string
  excerpt: string
  score: number
}

export interface DetectionRecord {
  id: string
  dataOrigin?: "live" | "demo"
  ruleId: string
  ruleTitle?: string
  mitreTechniques?: string[]
  eventIds?: string[]
  attackName: string
  aptId?: AptId
  phase: string
  deviceId: string
  sourceIp?: string
  destinationIp?: string
  processName?: string
  commandLine?: string
  confidence: number
  summary: string
  /** Written by a language model after the detection was saved. */
  aiSummary?: string
  aiModel?: string
  ragMode: "local-rag" | "llm-rag"
  ragCitations: RagCitation[]
  matchedClauses: string[]
  status: DetectionStatus
  /** True only once SMTP accepted the message. */
  emailSent: boolean
  emailStatus?: EmailOutboxEntry["status"]
  emailOutboxId?: string
  analystNotes?: string
  resolvedBy?: string
  /** How often the same activity was seen. Missing means once. */
  occurrences?: number
  lastSeenAt?: string
  createdAt: string
  updatedAt: string
}

export const TELEMETRY_CATEGORIES = [
  "process",
  "network",
  "registry",
  "file",
  "library",
  "email",
  "security",
  "sysmon",
  "dns",
  "authentication",
] as const

export type TelemetryCategory = (typeof TELEMETRY_CATEGORIES)[number]

export interface TelemetryEvent {
  id: string
  timestamp: string
  category: TelemetryCategory
  deviceId: string
  userId?: string
  eventCode?: number
  eventProvider?: string
  eventAction?: string
  processName?: string
  parentProcessName?: string
  parentImagePath?: string
  parentCommandLine?: string
  commandLine?: string
  sourceIp?: string
  destinationIp?: string
  destinationDomain?: string
  url?: string
  sourcePort?: number
  destinationPort?: number
  direction?: "inbound" | "outbound"
  sourceInternal?: boolean
  destinationInternal?: boolean
  bytesOut?: number
  bytesIn?: number
  registryPath?: string
  registryValueData?: string
  registryAction?: string
  fileName?: string
  filePath?: string
  fileExtension?: string
  fileHash?: string
  attachmentName?: string
  macroEnabled?: boolean
  logonType?: string
  taskName?: string
  imagePath?: string
  message?: string
  raw?: Record<string, unknown>
}

export type IntelSource =
  | "CISA-KEV"
  | "FeodoTracker"
  | "OTX"
  | "CIRCL"
  | "Botvrij"
  | "OpenPhish"
  | "Maltrail"
  | "Spamhaus"
  | "IPsum"
  | "EmergingThreats"
  | "CINS"
  | "Blocklist.de"

export interface IntelIndicator {
  id: string
  source: IntelSource
  type: "cve" | "ip" | "domain" | "url" | "hash"
  value: string
  title: string
  description: string
  severity: "low" | "medium" | "high" | "critical"
  relatedApts: AptId[]
  publishedAt?: string
  fetchedAt: string
}

export interface SyncLogEntry {
  id: string
  category: "github-sync" | "intel-pull" | "manual-rule" | "feedback" | "detection" | "email" | "elastic" | "account" | "settings" | "collector"
  message: string
  status: "info" | "success" | "warning" | "error"
  timestamp: string
  actor?: string
}

export interface FeedbackEntry {
  id: string
  targetType: "rule" | "detection" | "general"
  targetId?: string
  verdict: "approve" | "discard" | "tune"
  comment: string
  analystEmail: string
  createdAt: string
}

export interface EmailOutboxEntry {
  id: string
  detectionId: string
  to: string
  subject: string
  body: string
  deliveryMode: "smtp" | "local-outbox"
  status: "sent" | "queued" | "failed"
  error?: string
  sentAt: string
}

export interface AutoSyncSettings {
  enabled: boolean
  intervalMinutes: number
  repo: string
  directory: string
  /** Maximum number of new or changed rules to fetch per run. */
  limit: number
  includeIntel: boolean
  lastRunAt?: string
}

/** A computer allowed to send its logs. Only a hash of its token is kept. */
export interface CollectorRecord {
  id: string
  name: string
  tokenHash: string
  createdBy: string
  createdAt: string
  lastSeenAt?: string
  eventCount: number
}

export interface SentinelStoreData {
  version: number
  users: UserRecord[]
  rules: StoredRule[]
  detections: DetectionRecord[]
  telemetryEvents: TelemetryEvent[]
  /** Lifetime count. `telemetryEvents` only retains the most recent events. */
  telemetryTotal: number
  intelIndicators: IntelIndicator[]
  syncLogs: SyncLogEntry[]
  feedback: FeedbackEntry[]
  emailOutbox: EmailOutboxEntry[]
  autoSync: AutoSyncSettings
  /** Synced files that could not be compiled, as sourceRef -> blob SHA, so they are not retried until they change. */
  sigmaSkips: Record<string, string>
  collectors?: CollectorRecord[]
  /** Feeds switched on or off by hand. Others use their default. */
  intelFeeds?: Partial<Record<IntelSource, boolean>>
  /** What was last pulled from feeds that can say whether they changed. */
  intelVersions?: Partial<Record<IntelSource, string>>
  lastGithubSyncAt?: string
  lastIntelPullAt?: string
}
