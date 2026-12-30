export type ApiResult<T> = { data: T; error?: never } | { data?: never; error: string }

/** Calls the app's own API. An expired session sends the user back to sign in. */
export async function api<T>(url: string, options: { method?: string; body?: unknown } = {}): Promise<ApiResult<T>> {
  let res: Response
  try {
    res = await fetch(url, {
      method: options.method || "GET",
      cache: "no-store",
      ...(options.body === undefined
        ? {}
        : { headers: { "Content-Type": "application/json" }, body: JSON.stringify(options.body) }),
    })
  } catch {
    return { error: "Could not reach the server. Check that it is running." }
  }
  if (res.status === 401) {
    window.location.assign(`/login?next=${encodeURIComponent(window.location.pathname + window.location.search)}`)
    return { error: "Your session has ended. Sign in again." }
  }
  const data = (await res.json().catch(() => null)) as (T & { error?: string; details?: string[] }) | null
  if (!res.ok || !data) {
    const message = data?.error || `The server returned an error (HTTP ${res.status}).`
    return { error: data?.details?.length ? `${message}: ${data.details.join(" ")}` : message }
  }
  return { data }
}

export interface ClientUser {
  id: string
  email: string
  name: string
  role: "analyst" | "admin"
  usesDefaultPassword: boolean
}
