import type { DetectionRecord, SentinelStoreData } from "./types"

export interface PictureBucket {
  label: string
  count: number
}

export interface SentinelPicture {
  activeRules: number
  detections: number
  telemetryEvents: number
  intelIndicators: number
  emails: number
  byStatus: PictureBucket[]
  byAttack: PictureBucket[]
  byPhase: PictureBucket[]
  byDay: PictureBucket[]
  byConfidence: PictureBucket[]
}

function countBy(items: string[]): PictureBucket[] {
  const map = new Map<string, number>()
  for (const item of items) {
    const label = item.trim() || "Unassigned"
    map.set(label, (map.get(label) || 0) + 1)
  }
  return [...map.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
}

function confidenceBand(value: number) {
  if (value < 40) return "Under 40"
  if (value < 70) return "40–69"
  if (value < 90) return "70–89"
  return "90–100"
}

export function pictureFromDetections(detections: DetectionRecord[]): Pick<
  SentinelPicture,
  "byStatus" | "byAttack" | "byPhase" | "byDay" | "byConfidence"
> {
  return {
    byStatus: countBy(detections.map((d) => d.status)),
    byAttack: countBy(detections.map((d) => d.aptId || d.attackName || "Unattributed")),
    byPhase: countBy(detections.map((d) => d.phase || "Unassigned")),
    byDay: countBy(
      detections
        .map((d) => (d.createdAt ? d.createdAt.slice(0, 10) : ""))
        .filter(Boolean),
    ).sort((a, b) => a.label.localeCompare(b.label)),
    byConfidence: countBy(detections.map((d) => confidenceBand(d.confidence))).sort((a, b) =>
      a.label.localeCompare(b.label),
    ),
  }
}

export function buildPicture(store: SentinelStoreData): SentinelPicture {
  return {
    activeRules: store.rules.filter((r) => r.status === "active").length,
    detections: store.detections.length,
    telemetryEvents: store.telemetryEvents.length,
    intelIndicators: store.intelIndicators.length,
    emails: store.emailOutbox.length,
    ...pictureFromDetections(store.detections),
  }
}
