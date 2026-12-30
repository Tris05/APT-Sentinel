import nodemailer from "nodemailer"
import type { DetectionRecord, EmailOutboxEntry } from "./types"

export async function dispatchAlertEmail(
  detection: DetectionRecord,
  recipientOverride?: string,
): Promise<EmailOutboxEntry> {
  const recipient = recipientOverride || process.env.ALERT_EMAIL_TO || "soc-triage@apt-sentinel.local"
  const subject = `[APT Sentinel][${detection.confidence}% Confidence] ${detection.attackName} (${detection.phase}) on ${detection.deviceId}`
  const body = [
    `Detection ID: ${detection.id}`,
    `Threat: ${detection.attackName}`,
    `Rule: ${detection.ruleTitle || detection.ruleId}`,
    `Lifecycle Phase: ${detection.phase}`,
    `Affected Host: ${detection.deviceId}`,
    `Confidence Score: ${detection.confidence}%`,
    `Status: ${detection.status}`,
    `RAG Mode: ${detection.ragMode}`,
    ``,
    `Summary:`,
    detection.summary,
    ``,
    `Matched Rule Clauses:`,
    ...detection.matchedClauses.map((c) => `  - ${c}`),
    ``,
    `Detected: ${detection.createdAt}`,
  ].join("\n")

  const entry = {
    id: `mail-${crypto.randomUUID().slice(0, 8)}`,
    detectionId: detection.id,
    to: recipient,
    subject,
    body,
  }

  const host = process.env.SMTP_HOST
  if (!host) {
    return { ...entry, deliveryMode: "local-outbox", status: "queued", sentAt: new Date().toISOString() }
  }

  const user = process.env.SMTP_USER
  const pass = process.env.SMTP_PASS
  try {
    const transporter = nodemailer.createTransport({
      host,
      port: Number(process.env.SMTP_PORT || 587),
      secure: process.env.SMTP_SECURE === "true",
      // Internal relays often accept mail without credentials.
      ...(user && pass ? { auth: { user, pass } } : {}),
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 20_000,
    })
    await transporter.sendMail({
      from: process.env.SMTP_FROM || user || "apt-sentinel@localhost",
      to: recipient,
      subject,
      text: body,
    })
    return { ...entry, deliveryMode: "smtp", status: "sent", sentAt: new Date().toISOString() }
  } catch (err) {
    return {
      ...entry,
      deliveryMode: "smtp",
      status: "failed",
      error: err instanceof Error ? err.message : String(err),
      sentAt: new Date().toISOString(),
    }
  }
}

export function isEmailAddress(value: string): boolean {
  return value.length <= 254 && /^[^\s@,;<>"]+@[^\s@,;<>"]+$/.test(value)
}
