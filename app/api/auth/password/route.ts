import { jsonError, readJsonObject, requireApiUser, respondWithSession } from "@/lib/auth-server"
import { hashPassword, passwordProblem, verifyPassword } from "@/lib/password"
import { appendSyncLog, updateStore } from "@/lib/store"

export async function POST(request: Request) {
  const auth = await requireApiUser()
  if (auth.errorResponse) return auth.errorResponse

  const body = await readJsonObject<{ currentPassword: string; newPassword: string }>(request)
  const currentPassword = String(body?.currentPassword || "")
  const newPassword = String(body?.newPassword || "")
  const problem = passwordProblem(newPassword)
  if (problem) return jsonError(problem, 400)
  if (newPassword === currentPassword) return jsonError("Choose a password you are not already using.", 400)

  const user = await updateStore((store) => {
    const record = store.users.find((u) => u.id === auth.user.id)
    if (!record || !verifyPassword(currentPassword, record.passwordHash)) return null
    record.passwordHash = hashPassword(newPassword)
    record.usesDefaultPassword = false
    record.passwordChangedAt = new Date().toISOString()
    appendSyncLog(store, {
      category: "account",
      message: `${record.email} changed their password.`,
      status: "info",
      actor: record.email,
    })
    return record
  })
  if (!user) return jsonError("Your current password is not correct.", 403)
  // Every other session is now invalid, so this one needs a fresh cookie.
  return respondWithSession(user)
}
