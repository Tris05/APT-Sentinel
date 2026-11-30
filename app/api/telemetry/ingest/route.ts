import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { evaluateRuleAgainstEvent, getSampleTelemetryBatch } from "@/lib/detection-engine"
import { dispatchAlertEmail } from "@/lib/email"
import { generateRagExplanation } from "@/lib/rag-explainer"
import { appendSyncLog, readStore, updateStore } from "@/lib/store"
import type { DetectionRecord, EmailOutboxEntry, TelemetryEvent } from "@/lib/types"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as {
      useSampleBatch?: boolean
      events?: Partial<TelemetryEvent>[]
      autoEmailThreshold?: number
    }

    const rawEvents = body.useSampleBatch
      ? getSampleTelemetryBatch()
      : Array.isArray(body.events)
        ? body.events
        : []

    if (rawEvents.length === 0) {
      return NextResponse.json(
        { error: "Provide telemetry events array or set useSampleBatch: true." },
        { status: 400 },
      )
    }

    const normalizedEvents: TelemetryEvent[] = rawEvents.map((e, idx) => ({
      id: e.id || `evt-${Date.now()}-${idx}`,
      timestamp: e.timestamp || new Date().toISOString(),
      category: e.category || "process",
      deviceId: e.deviceId || "UNKNOWN-HOST",
      userId: e.userId,
      eventCode: e.eventCode,
      eventProvider: e.eventProvider,
      eventAction: e.eventAction,
      processName: e.processName,
      parentProcessName: e.parentProcessName,
      commandLine: e.commandLine,
      sourceIp: e.sourceIp,
      destinationIp: e.destinationIp,
      destinationDomain: e.destinationDomain,
      destinationPort: e.destinationPort,
      sourceInternal: e.sourceInternal,
      destinationInternal: e.destinationInternal,
      bytesOut: e.bytesOut,
      bytesIn: e.bytesIn,
      registryPath: e.registryPath,
      registryValueData: e.registryValueData,
      registryAction: e.registryAction,
      fileName: e.fileName,
      filePath: e.filePath,
      fileExtension: e.fileExtension,
      attachmentName: e.attachmentName,
      macroEnabled: e.macroEnabled,
      logonType: e.logonType,
      taskName: e.taskName,
      imagePath: e.imagePath,
      message: e.message,
      raw: e.raw,
    }))

    const snapshot = await readStore()
    const activeRules = snapshot.rules.filter((r) => r.status === "active")
    const threshold = body.autoEmailThreshold ?? 85

    const createdDetections: DetectionRecord[] = []
    const emailsToStore: EmailOutboxEntry[] = []

    for (const event of normalizedEvents) {
      for (const rule of activeRules) {
        const evalResult = evaluateRuleAgainstEvent(rule, event, snapshot.intelIndicators)
        if (!evalResult.matched) continue

        const rag = await generateRagExplanation({
          rule,
          event,
          matchedClauses: evalResult.matchedClauses,
          matchedIntel: evalResult.matchedIntel,
          allIntel: snapshot.intelIndicators,
        })

        const now = new Date().toISOString()
        const detection: DetectionRecord = {
          id: `D-${Math.floor(10000 + Math.random() * 89999)}`,
          ruleId: rule.id,
          attackName: rule.aptId ? rule.aptId.toUpperCase() : rule.title,
          aptId: rule.aptId || undefined,
          phase: rule.phaseId || rule.title.split("-")[0].trim(),
          deviceId: event.deviceId,
          sourceIp: event.sourceIp,
          destinationIp: event.destinationIp,
          processName: event.processName,
          commandLine: event.commandLine,
          confidence: evalResult.confidence,
          summary: rag.summary,
          ragMode: rag.ragMode,
          ragCitations: rag.citations,
          matchedClauses: evalResult.matchedClauses,
          status: "Active",
          emailSent: false,
          createdAt: now,
          updatedAt: now,
        }

        if (detection.confidence >= threshold) {
          const mail = await dispatchAlertEmail(detection)
          detection.emailSent = mail.status !== "failed"
          detection.emailOutboxId = mail.id
          emailsToStore.push(mail)
        }

        createdDetections.push(detection)
      }
    }

    await updateStore((store) => {
      store.telemetryEvents.unshift(...normalizedEvents)
      if (store.telemetryEvents.length > 200) {
        store.telemetryEvents = store.telemetryEvents.slice(0, 200)
      }
      store.detections.unshift(...createdDetections)
      if (emailsToStore.length > 0) {
        store.emailOutbox.unshift(...emailsToStore)
      }
      appendSyncLog(store, {
        category: "detection",
        message: `Evaluated ${normalizedEvents.length} telemetry event(s) against ${activeRules.length} active rule(s): triggered ${createdDetections.length} detection(s), ${emailsToStore.length} alert email(s).`,
        status: createdDetections.length > 0 ? "warning" : "info",
        actor: auth.session.email,
      })
    })

    return NextResponse.json({
      evaluatedEvents: normalizedEvents.length,
      rulesChecked: activeRules.length,
      detectionsTriggered: createdDetections.length,
      emailsDispatched: emailsToStore.length,
      detections: createdDetections,
    })
  } catch (err) {
    return NextResponse.json(
      { error: `Telemetry ingestion failed: ${err instanceof Error ? err.message : String(err)}` },
      { status: 400 },
    )
  }
}
