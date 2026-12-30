"use client"

import { useCallback, useEffect, useState } from "react"
import { ActionButton, Field, inputClass, Notice, Tag, type NoticeState } from "@/components/dashboard/ui"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { api, type ClientUser } from "@/lib/client-api"
import { cn } from "@/lib/utils"

function PasswordCard({ onChanged }: { onChanged: () => Promise<void> }) {
  const [current, setCurrent] = useState("")
  const [next, setNext] = useState("")
  const [repeat, setRepeat] = useState("")
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit() {
    if (next !== repeat) {
      setNotice({ tone: "error", text: "The new passwords do not match." })
      return
    }
    setBusy(true)
    const { error } = await api("/api/auth/password", {
      method: "POST",
      body: { currentPassword: current, newPassword: next },
    })
    if (error) {
      setNotice({ tone: "error", text: error })
    } else {
      setCurrent("")
      setNext("")
      setRepeat("")
      setNotice({ tone: "ok", text: "Password changed. Other devices have been signed out." })
      await onChanged()
    }
    setBusy(false)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Change password</CardTitle>
      </CardHeader>
      <CardContent>
        <form
          className="max-w-sm space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            void submit()
          }}
        >
          <Field label="Current password">
            <input
              type="password"
              autoComplete="current-password"
              required
              value={current}
              onChange={(e) => setCurrent(e.target.value)}
              className={inputClass}
            />
          </Field>
          <Field label="New password (at least 8 characters)">
            <input
              type="password"
              autoComplete="new-password"
              required
              minLength={8}
              value={next}
              onChange={(e) => setNext(e.target.value)}
              className={inputClass}
            />
          </Field>
          <Field label="Repeat new password">
            <input
              type="password"
              autoComplete="new-password"
              required
              value={repeat}
              onChange={(e) => setRepeat(e.target.value)}
              className={inputClass}
            />
          </Field>
          <Notice notice={notice} />
          <ActionButton type="submit" variant="primary" disabled={busy}>
            {busy ? "Saving..." : "Change password"}
          </ActionButton>
        </form>
      </CardContent>
    </Card>
  )
}

function UsersCard({ user, onChanged }: { user: ClientUser; onChanged: () => Promise<void> }) {
  const [users, setUsers] = useState<Array<ClientUser & { createdAt: string }>>([])
  const [notice, setNotice] = useState<NoticeState | null>(null)
  const [confirmId, setConfirmId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    const { data, error } = await api<{ users: Array<ClientUser & { createdAt: string }> }>("/api/users")
    if (data) setUsers(data.users)
    else setNotice({ tone: "error", text: error })
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  async function run(id: string, method: "PATCH" | "DELETE", body?: unknown) {
    setBusy(true)
    setNotice(null)
    const { error } = await api(`/api/users/${id}`, { method, body })
    setConfirmId(null)
    if (error) {
      setNotice({ tone: "error", text: error })
      await load()
    } else {
      await onChanged()
      // Giving up the admin role hides this card, so its list no longer loads.
      if (id !== user.id) await load()
    }
    setBusy(false)
  }

  return (
    <Card>
      <CardHeader className="pb-2">
        <CardTitle className="text-base">People with access</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <Notice notice={notice} />
        <div className="overflow-auto rounded-md border">
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-left">
              <tr className="border-b">
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Role</th>
                <th className="px-3 py-2">Added</th>
                <th className="px-3 py-2">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-b last:border-0">
                  <td className="px-3 py-2">
                    <div className="flex flex-wrap items-center gap-2">
                      {u.name}
                      {u.id === user.id && <Tag>You</Tag>}
                      {u.usesDefaultPassword && (
                        <Tag className="border-amber-500/40 text-amber-300">Default password</Tag>
                      )}
                    </div>
                    <div className="text-xs text-muted-foreground">{u.email}</div>
                  </td>
                  <td className="px-3 py-2">
                    <select
                      aria-label={`Role of ${u.email}`}
                      value={u.role}
                      disabled={busy}
                      onChange={(e) => run(u.id, "PATCH", { role: e.target.value })}
                      className={cn(inputClass, "w-auto")}
                    >
                      <option value="analyst">Analyst</option>
                      <option value="admin">Administrator</option>
                    </select>
                  </td>
                  <td className="px-3 py-2 text-xs text-muted-foreground">{new Date(u.createdAt).toLocaleDateString()}</td>
                  <td className="px-3 py-2 text-right">
                    {u.id !== user.id &&
                      (confirmId === u.id ? (
                        <ActionButton
                          className="h-8 border-destructive/60 text-red-300"
                          disabled={busy}
                          onClick={() => run(u.id, "DELETE")}
                        >
                          Confirm removal
                        </ActionButton>
                      ) : (
                        <ActionButton className="h-8" onClick={() => setConfirmId(u.id)}>
                          Remove
                        </ActionButton>
                      ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </CardContent>
    </Card>
  )
}

export function AccountTab({ user, onChanged }: { user: ClientUser | null; onChanged: () => Promise<void> }) {
  if (!user) return null
  return (
    <div className="space-y-6">
      <PasswordCard onChanged={onChanged} />
      {user.role === "admin" && <UsersCard user={user} onChanged={onChanged} />}
    </div>
  )
}
