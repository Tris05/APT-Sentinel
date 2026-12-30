import { jsonError, readJsonObject, respondWithSession } from "@/lib/auth-server"
import { isEmailAddress } from "@/lib/email"
import { hashPassword, passwordProblem } from "@/lib/password"
import { appendSyncLog, updateStore } from "@/lib/store"
import type { UserRecord } from "@/lib/types"

export async function POST(request: Request) {
  if (process.env.ALLOW_REGISTRATION === "false") {
    return jsonError("Registration is turned off. Ask an administrator for an account.", 403)
  }
  const body = await readJsonObject<{ email: string; password: string; name: string }>(request)
  const email = String(body?.email || "").trim().toLowerCase()
  const password = String(body?.password || "")
  const name = String(body?.name || "").trim().slice(0, 100) || email.split("@")[0]

  if (!isEmailAddress(email)) return jsonError("Please provide a valid email address.", 400)
  const problem = passwordProblem(password)
  if (problem) return jsonError(problem, 400)

  const user = await updateStore((store) => {
    if (store.users.some((u) => u.email.toLowerCase() === email)) return null
    const created: UserRecord = {
      id: `usr-${crypto.randomUUID().slice(0, 8)}`,
      email,
      name,
      role: "analyst",
      passwordHash: hashPassword(password),
      createdAt: new Date().toISOString(),
    }
    store.users.push(created)
    appendSyncLog(store, { category: "account", message: `${email} registered as an analyst.`, status: "info", actor: email })
    return created
  })
  if (!user) return jsonError("An account with this email already exists.", 409)
  return respondWithSession(user, 201)
}
