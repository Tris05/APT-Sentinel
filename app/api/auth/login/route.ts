import { NextResponse } from "next/server"
import { attachSessionCookie } from "@/lib/auth-server"
import { verifyPassword } from "@/lib/password"
import { signSessionToken } from "@/lib/session"
import { readStore } from "@/lib/store"

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as { email?: string; password?: string }
    const email = (body.email || "").trim().toLowerCase()
    const password = body.password || ""

    if (!email || !password) {
      return NextResponse.json({ error: "Email and password are required." }, { status: 400 })
    }

    const store = await readStore()
    const user = store.users.find((u) => u.email.toLowerCase() === email)
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return NextResponse.json({ error: "Invalid email or password." }, { status: 401 })
    }

    const token = await signSessionToken({
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
    })

    const res = NextResponse.json({
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    })
    attachSessionCookie(res, token)
    return res
  } catch {
    return NextResponse.json({ error: "Invalid login request." }, { status: 400 })
  }
}
