import { aptIdToName } from "./data"
import type { DetectionRecord } from "./types"

export interface PictureBucket {
  label: string
  count: number
}

export interface DetectionPicture {
  byStatus: PictureBucket[]
  byAttack: PictureBucket[]
  byPhase: PictureBucket[]
  byDay: PictureBucket[]
  byConfidence: PictureBucket[]
}

const CONFIDENCE_BANDS = ["Under 40", "40–69", "70–89", "90–100"]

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
  if (value < 40) return CONFIDENCE_BANDS[0]
  if (value < 70) return CONFIDENCE_BANDS[1]
  if (value < 90) return CONFIDENCE_BANDS[2]
  return CONFIDENCE_BANDS[3]
}

export function pictureFromDetections(detections: DetectionRecord[]): DetectionPicture {
  return {
    byStatus: countBy(detections.map((d) => d.status)),
    byAttack: countBy(detections.map((d) => d.aptId ? aptIdToName[d.aptId] : "Unattributed")),
    byPhase: countBy(detections.map((d) => d.phase || "Unassigned")),
    byDay: countBy(
      detections
        .map((d) => (d.createdAt ? d.createdAt.slice(0, 10) : ""))
        .filter(Boolean),
    ).sort((a, b) => a.label.localeCompare(b.label)),
    byConfidence: countBy(detections.map((d) => confidenceBand(d.confidence))).sort((a, b) =>
      CONFIDENCE_BANDS.indexOf(a.label) - CONFIDENCE_BANDS.indexOf(b.label),
    ),
  }
}
