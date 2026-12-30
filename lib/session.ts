import type { SessionPayload } from "./types"

export const SESSION_COOKIE_NAME = "apt_sentinel_session"
export const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7 // 7 days

function getSecret(): string {
  const secret = process.env.AUTH_SECRET
  if (secret && secret.length >= 32) return secret
  // The development fallback is public, so using it in production would let anyone forge a session.
  if (process.env.NODE_ENV === "production") {
    throw new Error("AUTH_SECRET must be set to a random value of at least 32 characters.")
  }
  return secret || "apt-sentinel-dev-secret-change-in-production-2026"
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = ""
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i])
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
}

function fromBase64Url(value: string): Uint8Array {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (value.length % 4)) % 4)
  const binary = atob(padded)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

async function importHmacKey(): Promise<CryptoKey> {
  const encoder = new TextEncoder()
  return crypto.subtle.importKey(
    "raw",
    encoder.encode(getSecret()),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  )
}

export async function signSessionToken(
  user: Omit<SessionPayload, "iat" | "exp">,
): Promise<string> {
  const now = Date.now()
  const payload: SessionPayload = { ...user, iat: now, exp: Math.floor(now / 1000) + SESSION_TTL_SECONDS }
  const encoder = new TextEncoder()
  const payloadB64 = toBase64Url(encoder.encode(JSON.stringify(payload)))
  const key = await importHmacKey()
  const sigBuffer = await crypto.subtle.sign("HMAC", key, encoder.encode(payloadB64))
  const sigB64 = toBase64Url(new Uint8Array(sigBuffer))
  return `${payloadB64}.${sigB64}`
}

export async function verifySessionToken(
  token: string | undefined | null,
): Promise<SessionPayload | null> {
  if (!token || !token.includes(".")) return null
  const [payloadB64, sigB64] = token.split(".")
  if (!payloadB64 || !sigB64) return null

  try {
    const encoder = new TextEncoder()
    const key = await importHmacKey()
    const sigBytes = fromBase64Url(sigB64)
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      sigBytes as unknown as BufferSource,
      encoder.encode(payloadB64),
    )
    if (!valid) return null

    const decoded = new TextDecoder().decode(fromBase64Url(payloadB64))
    const payload = JSON.parse(decoded) as SessionPayload
    if (!payload.sub || !payload.email || typeof payload.exp !== "number") {
      return null
    }
    if (payload.exp < Math.floor(Date.now() / 1000)) {
      return null
    }
    return payload
  } catch {
    return null
  }
}
