import { NextResponse } from "next/server"
import { jsonError, requireApiUser } from "@/lib/auth-server"
import { queueExplanation } from "@/lib/explainer"
import { llmStatus } from "@/lib/llm"
import { readStore } from "@/lib/store"

/** Queues an AI explanation. It is written in the background and appears on the detection. */
export async function POST(_request: Request, { params }: { params: Promise<{ id: string }> }) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const { id } = await params
  if (!(await readStore()).detections.some((d) => d.id === id)) return jsonError("Detection not found.", 404)
  if (!(await llmStatus()).available) {
    return jsonError("No AI model is available. Start Ollama or set OPENAI_API_KEY.", 503)
  }
  if (!queueExplanation(id)) return jsonError("Too many explanations are waiting. Try again in a few minutes.", 429)
  return NextResponse.json({ queued: true }, { status: 202 })
}
