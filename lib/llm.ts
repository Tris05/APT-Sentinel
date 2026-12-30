/** Finds and calls the language model: OpenAI when a key is set, otherwise a local Ollama server. */

interface LlmTarget {
  provider: "openai" | "ollama"
  model: string
  url: string
  headers: Record<string, string>
}

export interface LlmStatus {
  available: boolean
  provider?: LlmTarget["provider"]
  model?: string
}

const DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434"
/** A local model may first have to be loaded from disk, which can take minutes. */
const GENERATE_TIMEOUT_MS = 240_000
const MAX_ANSWER_LENGTH = 1500

const shared = globalThis as typeof globalThis & {
  __sentinelLlm?: { target: LlmTarget | null; key: string; expires: number }
}

const trimUrl = (url: string) => url.trim().replace(/\/+$/, "")

async function findOllama(): Promise<LlmTarget | null> {
  const configured = process.env.OLLAMA_URL?.trim()
  if (configured?.toLowerCase() === "off") return null
  const base = trimUrl(configured || DEFAULT_OLLAMA_URL)
  try {
    const res = await fetch(`${base}/api/tags`, { signal: AbortSignal.timeout(2000) })
    if (!res.ok) return null
    const { models = [] } = (await res.json()) as {
      models?: Array<{ name: string; details?: { family?: string } }>
    }
    const wanted = process.env.OLLAMA_MODEL?.trim()
    const model = wanted
      ? models.find((m) => m.name === wanted || m.name === `${wanted}:latest`)
      : models.find((m) => !/embed|bert/i.test(`${m.name} ${m.details?.family ?? ""}`))
    return model ? { provider: "ollama", model: model.name, url: `${base}/api/chat`, headers: {} } : null
  } catch {
    return null
  }
}

async function findTarget(): Promise<LlmTarget | null> {
  const key = process.env.OPENAI_API_KEY
  if (!key) return findOllama()
  return {
    provider: "openai",
    model: process.env.OPENAI_MODEL || "gpt-4o-mini",
    url: "https://api.openai.com/v1/chat/completions",
    headers: { Authorization: `Bearer ${key}` },
  }
}

async function resolveLlm(): Promise<LlmTarget | null> {
  const key = [process.env.OPENAI_API_KEY, process.env.OPENAI_MODEL, process.env.OLLAMA_URL, process.env.OLLAMA_MODEL].join("|")
  const cached = shared.__sentinelLlm
  if (cached && cached.key === key && cached.expires > Date.now()) return cached.target
  const target = await findTarget()
  shared.__sentinelLlm = { target, key, expires: Date.now() + (target ? 60_000 : 20_000) }
  return target
}

export async function llmStatus(): Promise<LlmStatus> {
  const target = await resolveLlm()
  return target ? { available: true, provider: target.provider, model: target.model } : { available: false }
}

export async function generateText(system: string, prompt: string): Promise<{ text: string; model: string }> {
  const target = await resolveLlm()
  if (!target) throw new Error("No AI model is available. Start Ollama or set OPENAI_API_KEY.")
  const messages = [
    { role: "system", content: system },
    { role: "user", content: prompt },
  ]
  const isOllama = target.provider === "ollama"
  let res: Response
  try {
    res = await fetch(target.url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...target.headers },
      body: JSON.stringify(
        isOllama
          ? { model: target.model, messages, stream: false, keep_alive: "10m", options: { temperature: 0.2, num_predict: 300 } }
          : { model: target.model, messages, temperature: 0.2, max_tokens: 300 },
      ),
      signal: AbortSignal.timeout(GENERATE_TIMEOUT_MS),
    })
  } catch (err) {
    shared.__sentinelLlm = undefined
    const timedOut = err instanceof Error && err.name === "TimeoutError"
    throw new Error(timedOut ? `${target.model} took too long to answer.` : `Could not reach ${target.model}.`)
  }
  if (!res.ok) throw new Error(`${target.model} returned an error (HTTP ${res.status}).`)
  const json = (await res.json()) as {
    message?: { content?: string }
    choices?: Array<{ message?: { content?: string } }>
  }
  const text = (isOllama ? json.message?.content : json.choices?.[0]?.message?.content)
    // Some local models print their reasoning first.
    ?.replace(/<think>[\s\S]*?(<\/think>|$)/gi, "")
    .trim()
    .slice(0, MAX_ANSWER_LENGTH)
  if (!text) throw new Error(`${target.model} returned an empty answer.`)
  return { text, model: target.model }
}
