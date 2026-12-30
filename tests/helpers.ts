import type { StoredRule, TelemetryEvent } from "../lib/types"

export function rule(elkQuery: string, extra: Partial<StoredRule> = {}): StoredRule {
  return {
    id: "rule",
    title: "Test rule",
    format: "elk",
    elkQuery,
    source: "manual",
    status: "active",
    level: "high",
    mitreTechniques: [],
    confidenceModifier: 0,
    author: "test",
    createdAt: "2026-01-01T00:00:00.000Z",
    updatedAt: "2026-01-01T00:00:00.000Z",
    ...extra,
  }
}

let counter = 0

export function event(extra: Partial<TelemetryEvent> = {}): TelemetryEvent {
  return {
    id: `event-${++counter}`,
    timestamp: "2026-01-01T00:00:00.000Z",
    category: "process",
    deviceId: "HOST-1",
    ...extra,
  }
}
