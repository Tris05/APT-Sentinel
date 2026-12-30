import { jsonError, readJsonObject, respondWithSession } from "@/lib/auth-server"
import { verifyPassword } from "@/lib/password"
import { clearLoginFailures, loginRetryAfter, recordLoginFailure } from "@/lib/rate-limit"
import { readStore } from "@/lib/store"

export async function POST(request: Request) {
  const body = await readJsonObject<{ email: string; password: string }>(request)
  const email = String(body?.email || "").trim().toLowerCase()
  const password = String(body?.password || "")
  if (!email || !password) return jsonError("Email and password are required.", 400)

  const client = request.headers.get("x-forwarded-for")?.split(",")[0].trim() || "local"
  const key = `${client}|${email}`
  const retryAfter = loginRetryAfter(key)
  if (retryAfter > 0) {
    return jsonError(`Too many failed attempts. Try again in ${Math.ceil(retryAfter / 60)} minute(s).`, 429)
  }

  const store = await readStore()
  const user = store.users.find((u) => u.email.toLowerCase() === email)
  if (!user || !verifyPassword(password, user.passwordHash)) {
    recordLoginFailure(key)
    return jsonError("Invalid email or password.", 401)
  }
  clearLoginFailures(key)
  return respondWithSession(user)
}
