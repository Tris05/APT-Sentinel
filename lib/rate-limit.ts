const WINDOW_MS = 15 * 60_000
const MAX_FAILURES = 10

const shared = globalThis as typeof globalThis & {
  __sentinelLoginFailures?: Map<string, { count: number; resetAt: number }>
}
const failures = (shared.__sentinelLoginFailures ??= new Map())

/** Seconds until another sign-in attempt is allowed, or 0 when it is allowed now. */
export function loginRetryAfter(key: string): number {
  const entry = failures.get(key)
  if (!entry || entry.resetAt <= Date.now()) return 0
  return entry.count >= MAX_FAILURES ? Math.ceil((entry.resetAt - Date.now()) / 1000) : 0
}

export function recordLoginFailure(key: string): void {
  const now = Date.now()
  if (failures.size > 10_000) {
    for (const [k, entry] of failures) if (entry.resetAt <= now) failures.delete(k)
  }
  const entry = failures.get(key)
  if (!entry || entry.resetAt <= now) failures.set(key, { count: 1, resetAt: now + WINDOW_MS })
  else entry.count++
}

export function clearLoginFailures(key: string): void {
  failures.delete(key)
}
