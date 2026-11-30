import { NextResponse } from "next/server"
import { requireApiSession } from "@/lib/auth-server"
import { appendSyncLog, updateStore } from "@/lib/store"

export async function POST(request: Request) {
  const auth = await requireApiSession()
  if (auth.errorResponse) return auth.errorResponse

  try {
    const body = (await request.json()) as {
      query?: string
      index?: string
      elasticUrl?: string
      apiKey?: string
    }

    const elasticUrl = (body.elasticUrl || process.env.ELASTICSEARCH_URL || "").replace(/\/+$/, "")
    const apiKey = body.apiKey || process.env.ELASTICSEARCH_API_KEY
    const index = (body.index || process.env.ELASTICSEARCH_INDEX || "logs-*,winlogbeat-*,filebeat-*").trim()
    const query = (body.query || "*").trim()

    if (!elasticUrl) {
      return NextResponse.json(
        {
          configured: false,
          error:
            "ELASTICSEARCH_URL is not configured. Provide an Elasticsearch endpoint URL in the Elastic Query panel or set ELASTICSEARCH_URL / ELASTICSEARCH_API_KEY in .env.local.",
        },
        { status: 400 },
      )
    }

    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    }
    if (apiKey) {
      headers.Authorization = `ApiKey ${apiKey}`
    } else if (process.env.ELASTICSEARCH_USERNAME && process.env.ELASTICSEARCH_PASSWORD) {
      const creds = Buffer.from(
        `${process.env.ELASTICSEARCH_USERNAME}:${process.env.ELASTICSEARCH_PASSWORD}`,
      ).toString("base64")
      headers.Authorization = `Basic ${creds}`
    }

    const esRes = await fetch(`${elasticUrl}/${encodeURIComponent(index)}/_search`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        size: 10,
        sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }],
        query: {
          query_string: {
            query,
          },
        },
      }),
      signal: AbortSignal.timeout(10000),
    })

    const esJson = (await esRes.json().catch(() => ({}))) as {
      hits?: { total?: { value?: number }; hits?: Array<{ _id: string; _index: string; _source: Record<string, unknown> }> }
      error?: unknown
    }

    if (!esRes.ok) {
      return NextResponse.json(
        { error: `Elasticsearch returned HTTP ${esRes.status}`, details: esJson.error || esJson },
        { status: 502 },
      )
    }

    const total = esJson.hits?.total?.value ?? 0
    const hits = (esJson.hits?.hits || []).map((h) => ({
      id: h._id,
      index: h._index,
      source: h._source,
    }))

    await updateStore((store) => {
      appendSyncLog(store, {
        category: "elastic",
        message: `Executed live Elasticsearch query on "${index}" -> ${total} total hit(s).`,
        status: "info",
        actor: auth.session.email,
      })
    })

    return NextResponse.json({ configured: true, total, hits })
  } catch (err) {
    return NextResponse.json(
      { error: `Elasticsearch query failed: ${err instanceof Error ? err.message : String(err)}` },
      { status: 502 },
    )
  }
}
