import { createHash, randomBytes } from "node:crypto"
import { readStore } from "./store"
import type { CollectorRecord, SentinelStoreData } from "./types"

const TOKEN_PREFIX = "aptc_"

export const MAX_COLLECTORS = 100

/** Tokens are long and random, so a plain hash is enough and stays fast on every request. */
const hashToken = (token: string) => createHash("sha256").update(token).digest("hex")

export type PublicCollector = Omit<CollectorRecord, "tokenHash">

export function publicCollector({ id, name, createdBy, createdAt, lastSeenAt, eventCount }: CollectorRecord): PublicCollector {
  return { id, name, createdBy, createdAt, lastSeenAt, eventCount }
}

/** Adds a collector and returns its token, which cannot be shown again. */
export function addCollector(
  store: SentinelStoreData,
  name: string,
  createdBy: string,
): { collector: CollectorRecord; token: string } {
  const token = TOKEN_PREFIX + randomBytes(32).toString("base64url")
  const collector: CollectorRecord = {
    id: `col-${crypto.randomUUID().slice(0, 8)}`,
    name,
    tokenHash: hashToken(token),
    createdBy,
    createdAt: new Date().toISOString(),
    eventCount: 0,
  }
  store.collectors = [...(store.collectors ?? []), collector]
  return { collector, token }
}

export function bearerToken(request: Request): string | null {
  return request.headers.get("authorization")?.match(/^Bearer\s+(\S+)$/i)?.[1] ?? null
}

export async function findCollector(token: string): Promise<CollectorRecord | null> {
  if (!token.startsWith(TOKEN_PREFIX)) return null
  const hash = hashToken(token)
  return (await readStore()).collectors?.find((collector) => collector.tokenHash === hash) ?? null
}
