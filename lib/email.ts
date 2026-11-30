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
    `Threat / Rule: ${detection.attackName}`,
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
    ...(detection.matchedClauses.length > 0
      ? detection.matchedClauses.map((c) => `  - ${c}`)
      : ["  - Static/Baseline detection"]),
    ``,
    `Timestamp: ${new Date().toISOString()}`,
  ].join("\n")

  const smtpHost = process.env.SMTP_HOST
  const smtpUser = process.env.SMTP_USER
  const smtpPass = process.env.SMTP_PASS

  if (smtpHost && smtpUser && smtpPass) {
    try {
      const transporter = nodemailer.createTransport({
        host: smtpHost,
        port: Number(process.env.SMTP_PORT || 587),
        secure: process.env.SMTP_SECURE === "true",
        auth: { user: smtpUser, pass: smtpPass },
      })
      await transporter.sendMail({
        from: process.env.SMTP_FROM || smtpUser,
        to: recipient,
        subject,
        text: body,
      })
      return {
        id: `mail-${crypto.randomUUID().slice(0, 8)}`,
        detectionId: detection.id,
        to: recipient,
        subject,
        body,
        deliveryMode: "smtp",
        status: "sent",
        sentAt: new Date().toISOString(),
      }
    } catch (err) {
      return {
        id: `mail-${crypto.randomUUID().slice(0, 8)}`,
        detectionId: detection.id,
        to: recipient,
        subject,
        body,
        deliveryMode: "smtp",
        status: "failed",
        error: err instanceof Error ? err.message : String(err),
        sentAt: new Date().toISOString(),
      }
    }
  }

  return {
    id: `mail-${crypto.randomUUID().slice(0, 8)}`,
    detectionId: detection.id,
    to: recipient,
    subject,
    body,
    deliveryMode: "local-outbox",
    status: "queued",
    sentAt: new Date().toISOString(),
  }
}
