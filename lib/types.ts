import type { AptId, PhaseId } from "./data"

export type UserRole = "analyst" | "admin"

export interface UserRecord {
  id: string
  email: string
  name: string
  role: UserRole
  passwordHash: string
  createdAt: string
}

export interface SessionPayload {
  sub: string
  email: string
  name: string
  role: UserRole
  exp: number
}

export type RuleFormat = "elk" | "sigma"
export type RuleSource = "builtin" | "github-sigma" | "manual"
export type RuleStatus = "active" | "deprecated" | "pending"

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
  ragMode: "local-rag" | "llm-rag"
  ragCitations: RagCitation[]
  matchedClauses: string[]
  status: DetectionStatus
  emailSent: boolean
  emailOutboxId?: string
  analystNotes?: string
  resolvedBy?: string
  createdAt: string
  updatedAt: string
}

export interface TelemetryEvent {
  id: string
  timestamp: string
  category: "process" | "network" | "registry" | "file" | "email" | "security" | "sysmon" | "dns" | "authentication"
  deviceId: string
  userId?: string
  eventCode?: number
  eventProvider?: string
  eventAction?: string
  processName?: string
  parentProcessName?: string
  commandLine?: string
  sourceIp?: string
  destinationIp?: string
  destinationDomain?: string
  destinationPort?: number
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
  attachmentName?: string
  macroEnabled?: boolean
  logonType?: string
  taskName?: string
  imagePath?: string
  message?: string
  raw?: Record<string, unknown>
}

export interface IntelIndicator {
  id: string
  source: "CISA-KEV" | "URLhaus" | "FeodoTracker" | "MITRE-ATTCK" | "OTX"
  type: "cve" | "ip" | "domain" | "url" | "hash" | "technique"
  value: string
  title: string
  description: string
  severity: "low" | "medium" | "high" | "critical"
  relatedApts: string[]
  publishedAt?: string
  fetchedAt: string
}

export interface SyncLogEntry {
  id: string
  category: "github-sync" | "intel-pull" | "manual-rule" | "feedback" | "detection" | "email" | "elastic"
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

export interface SentinelStoreData {
  version: number
  users: UserRecord[]
  rules: StoredRule[]
  detections: DetectionRecord[]
  telemetryEvents: TelemetryEvent[]
  intelIndicators: IntelIndicator[]
  syncLogs: SyncLogEntry[]
  feedback: FeedbackEntry[]
  emailOutbox: EmailOutboxEntry[]
  lastGithubSyncAt?: string
  lastIntelPullAt?: string
}
