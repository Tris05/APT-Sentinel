import { NextResponse } from "next/server"
import { attachSessionCookie } from "@/lib/auth-server"
import { hashPassword } from "@/lib/password"
import { signSessionToken } from "@/lib/session"
import { updateStore } from "@/lib/store"
import type { UserRecord } from "@/lib/types"

export async function POST(request: Request) {
  try {
    const body = (await request.json()) as {
      email?: string
      password?: string
      name?: string
    }
    const email = (body.email || "").trim().toLowerCase()
    const password = body.password || ""
    const name = (body.name || "").trim() || email.split("@")[0] || "Analyst"

    if (!email || !email.includes("@")) {
      return NextResponse.json({ error: "Please provide a valid email address." }, { status: 400 })
    }
    if (password.length < 8) {
      return NextResponse.json(
        { error: "Password must be at least 8 characters long." },
        { status: 400 },
      )
    }

    const result = await updateStore((store) => {
      const exists = store.users.some((u) => u.email.toLowerCase() === email)
      if (exists) {
        return { error: "An account with this email already exists." }
      }
      const user: UserRecord = {
        id: `usr-${crypto.randomUUID().slice(0, 8)}`,
        email,
        name,
        role: "analyst",
        passwordHash: hashPassword(password),
        createdAt: new Date().toISOString(),
      }
      store.users.push(user)
      return { user }
    })

    if ("error" in result) {
      return NextResponse.json({ error: result.error }, { status: 409 })
    }

    const token = await signSessionToken({
      sub: result.user.id,
      email: result.user.email,
      name: result.user.name,
      role: result.user.role,
    })

    const res = NextResponse.json(
      {
        user: {
          id: result.user.id,
          email: result.user.email,
          name: result.user.name,
          role: result.user.role,
        },
      },
      { status: 201 },
    )
    attachSessionCookie(res, token)
    return res
  } catch {
    return NextResponse.json({ error: "Invalid registration payload." }, { status: 400 })
  }
}
