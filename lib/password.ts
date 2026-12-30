import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto"

export function hashPassword(password: string): string {
  const salt = randomBytes(16).toString("hex")
  const derived = scryptSync(password, salt, 64).toString("hex")
  return `${salt}:${derived}`
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const [salt, expectedHex] = storedHash.split(":")
  if (!salt || !expectedHex) return false
  try {
    const actual = scryptSync(password, salt, 64)
    const expected = Buffer.from(expectedHex, "hex")
    if (actual.length !== expected.length) return false
    return timingSafeEqual(actual, expected)
  } catch {
    return false
  }
}

export function passwordProblem(password: string): string | null {
  if (password.length < 8) return "Password must be at least 8 characters long."
  if (password.length > 200) return "Password must be at most 200 characters long."
  return null
}
