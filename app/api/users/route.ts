import { NextResponse } from "next/server"
import { requireApiUser } from "@/lib/auth-server"
import { readStore } from "@/lib/store"

export async function GET() {
  const auth = await requireApiUser({ admin: true })
  if (auth.errorResponse) return auth.errorResponse

  const store = await readStore()
  return NextResponse.json({
    users: store.users.map(({ id, email, name, role, createdAt, usesDefaultPassword }) => ({
      id,
      email,
      name,
      role,
      createdAt,
      usesDefaultPassword: Boolean(usesDefaultPassword),
    })),
  })
}
