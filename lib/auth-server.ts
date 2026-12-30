import { cookies } from "next/headers"
import { NextResponse } from "next/server"
import { SESSION_COOKIE_NAME, SESSION_TTL_SECONDS, signSessionToken, verifySessionToken } from "./session"
import { readStore } from "./store"
import type { UserRecord } from "./types"

export type CurrentUser = Pick<UserRecord, "id" | "email" | "name" | "role"> & { usesDefaultPassword: boolean }

/** The signed-in user as stored now, so role changes and removed accounts take effect at once. */
export async function getCurrentUser(): Promise<CurrentUser | null> {
  const cookieStore = await cookies()
  const session = await verifySessionToken(cookieStore.get(SESSION_COOKIE_NAME)?.value)
  if (!session) return null

  const store = await readStore()
  const user = store.users.find((u) => u.id === session.sub)
  if (!user) return null
  if (user.passwordChangedAt && !((session.iat ?? 0) >= Date.parse(user.passwordChangedAt))) return null
  return {
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    usesDefaultPassword: Boolean(user.usesDefaultPassword),
  }
}

export async function requireApiUser(options?: {
  admin?: boolean
}): Promise<{ user: CurrentUser; errorResponse?: never } | { user?: never; errorResponse: NextResponse }> {
  const user = await getCurrentUser()
  if (!user) return { errorResponse: jsonError("Unauthorized. Please sign in.", 401) }
  if (options?.admin && user.role !== "admin") {
    return { errorResponse: jsonError("Only administrators can do this.", 403) }
  }
  return { user }
}

export function jsonError(error: string, status: number, extra: Record<string, unknown> = {}): NextResponse {
  return NextResponse.json({ error, ...extra }, { status })
}

/** Parses a JSON object body, or returns null when the body is anything else. */
export async function readJsonObject<T extends object>(request: Request): Promise<Partial<T> | null> {
  const body: unknown = await request.json().catch(() => null)
  return body && typeof body === "object" && !Array.isArray(body) ? (body as Partial<T>) : null
}

/** Responds with the user and signs them in. */
export async function respondWithSession(user: UserRecord, status = 200): Promise<NextResponse> {
  const { id, email, name, role } = user
  const token = await signSessionToken({ sub: id, email, name, role })
  const res = NextResponse.json(
    { user: { id, email, name, role, usesDefaultPassword: Boolean(user.usesDefaultPassword) } },
    { status },
  )
  res.cookies.set(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: SESSION_TTL_SECONDS,
  })
  return res
}
