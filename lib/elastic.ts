export interface ElasticTarget {
  url: string
  headers: Record<string, string>
}

export class ElasticConfigError extends Error {}

/**
 * Picks the endpoint and credentials for a query. The server's own credentials
 * are only ever sent to the configured endpoint, never to one typed by a user.
 */
export function resolveElasticTarget(input: {
  customUrl?: string
  customApiKey?: string
  allowCustom: boolean
}): ElasticTarget {
  const configured = process.env.ELASTICSEARCH_URL?.trim().replace(/\/+$/, "")
  const custom = input.customUrl?.trim().replace(/\/+$/, "")
  const headers: Record<string, string> = { "Content-Type": "application/json" }

  if (custom && custom !== configured) {
    if (!input.allowCustom) {
      throw new ElasticConfigError("Only administrators can query an endpoint other than the configured one.")
    }
    let url: URL
    try {
      url = new URL(custom)
    } catch {
      throw new ElasticConfigError("The Elasticsearch URL is not valid.")
    }
    if (url.protocol !== "http:" && url.protocol !== "https:") {
      throw new ElasticConfigError("The Elasticsearch URL must start with http:// or https://.")
    }
    if (url.username || url.password) {
      throw new ElasticConfigError("Do not put credentials in the URL. Use the API key field.")
    }
    if (input.customApiKey) headers.Authorization = `ApiKey ${input.customApiKey}`
    return { url: custom, headers }
  }

  if (!configured) {
    throw new ElasticConfigError(
      "No Elasticsearch endpoint is configured. Set ELASTICSEARCH_URL in .env.local, or enter an endpoint above.",
    )
  }
  if (process.env.ELASTICSEARCH_API_KEY) {
    headers.Authorization = `ApiKey ${process.env.ELASTICSEARCH_API_KEY}`
  } else if (process.env.ELASTICSEARCH_USERNAME && process.env.ELASTICSEARCH_PASSWORD) {
    const credentials = `${process.env.ELASTICSEARCH_USERNAME}:${process.env.ELASTICSEARCH_PASSWORD}`
    headers.Authorization = `Basic ${Buffer.from(credentials).toString("base64")}`
  }
  return { url: configured, headers }
}
