import { NextResponse } from "next/server"
import { jsonError, readJsonObject, requireApiUser } from "@/lib/auth-server"
import { ElasticConfigError, resolveElasticTarget, type ElasticTarget } from "@/lib/elastic"
import { appendSyncLog, updateStore } from "@/lib/store"

const MAX_HITS = 100

interface SearchResponse {
  hits?: {
    total?: { value?: number } | number
    hits?: Array<{ _id: string; _index: string; _source: Record<string, unknown> }>
  }
  error?: { reason?: string; root_cause?: Array<{ reason?: string }> } | string
}

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{
    query: string
    index: string
    elasticUrl: string
    apiKey: string
    size: number
  }>(request)
  const query = String(body?.query || "").trim() || "*"
  const index =
    String(body?.index || "").trim() || process.env.ELASTICSEARCH_INDEX || "logs-*,winlogbeat-*,filebeat-*"
  const size = Math.max(1, Math.min(MAX_HITS, Math.floor(Number(body?.size)) || 25))

  let target: ElasticTarget
  try {
    target = resolveElasticTarget({
      customUrl: typeof body?.elasticUrl === "string" ? body.elasticUrl : undefined,
      customApiKey: typeof body?.apiKey === "string" ? body.apiKey.trim() : undefined,
      allowCustom: auth.user.role === "admin" || process.env.NODE_ENV !== "production",
    })
  } catch (err) {
    if (err instanceof ElasticConfigError) return jsonError(err.message, 400)
    throw err
  }

  let res: Response
  let json: SearchResponse | null
  try {
    res = await fetch(
      `${target.url}/${encodeURIComponent(index)}/_search?ignore_unavailable=true&allow_no_indices=true`,
      {
        method: "POST",
        headers: target.headers,
        body: JSON.stringify({
          size,
          track_total_hits: true,
          sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
          query: { query_string: { query } },
        }),
        redirect: "error",
        signal: AbortSignal.timeout(10000),
      },
    )
    json = (await res.json().catch(() => null)) as SearchResponse | null
  } catch (err) {
    const timedOut = err instanceof Error && err.name === "TimeoutError"
    return jsonError(
      timedOut ? "Elasticsearch did not answer within 10 seconds." : "Could not connect to the Elasticsearch endpoint.",
      502,
    )
  }

  if (!res.ok) {
    const reason =
      typeof json?.error === "string" ? json.error : json?.error?.root_cause?.[0]?.reason || json?.error?.reason
    return jsonError(`Elasticsearch returned HTTP ${res.status}${reason ? `: ${reason}` : ""}`, 502)
  }
  if (!json?.hits) return jsonError("The endpoint answered, but not with an Elasticsearch search result.", 502)

  const total = typeof json.hits.total === "number" ? json.hits.total : (json.hits.total?.value ?? 0)
  const hits = (json.hits.hits || []).map((h) => ({ id: h._id, index: h._index, source: h._source }))

  await updateStore((store) => {
    appendSyncLog(store, {
      category: "elastic",
      message: `Searched Elasticsearch index "${index}": ${total} hit(s).`,
      status: "info",
      actor: auth.user.email,
    })
  })
  return NextResponse.json({ total, hits })
}
