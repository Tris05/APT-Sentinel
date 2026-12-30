"use client"

import type React from "react"
import { useSearchParams } from "next/navigation"
import { Suspense, useState } from "react"
import Link from "next/link"

function Login() {
  const searchParams = useSearchParams()
  const requestedPath = searchParams.get("next") || ""
  // Only same-site paths: "//host" and "/\\host" would leave the site.
  const nextPath = /^\/(?![/\\])/.test(requestedPath) ? requestedPath : "/dashboard"

  const [mode, setMode] = useState<"login" | "register">("login")
  const [name, setName] = useState("")
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault()
    setError(null)
    setLoading(true)

    try {
      const endpoint = mode === "login" ? "/api/auth/login" : "/api/auth/register"
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          mode === "login" ? { email, password } : { name, email, password },
        ),
      })

      const data = (await res.json().catch(() => ({}))) as { error?: string }
      if (!res.ok) {
        setError(data.error || "Authentication failed.")
        setLoading(false)
        return
      }

      // A full load, so nothing the router cached for a previous session is reused.
      window.location.assign(nextPath)
    } catch {
      setError("Network error while contacting authentication service.")
      setLoading(false)
    }
  }

  function fillDemoCredentials() {
    setMode("login")
    setEmail("analyst@apt-sentinel.local")
    setPassword("Sentinel@2026!")
    setError(null)
  }

  return (
    <main className="min-h-dvh bg-background text-foreground flex items-center justify-center px-6 py-12">
      <div className="w-full max-w-md rounded-xl border bg-card p-6 shadow-sm">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-2xl font-semibold">
              {mode === "login" ? "Analyst Access" : "Create Analyst Account"}
            </h1>
            <p className="mt-1 text-sm text-muted-foreground">
              {mode === "login"
                ? "Sign in to the analyst console."
                : "Create an analyst account."}
            </p>
          </div>
          <Link href="/" className="text-xs text-muted-foreground hover:text-foreground">
            Home
          </Link>
        </div>

        <div className="mt-5 grid grid-cols-2 gap-1 rounded-lg bg-muted p-1">
          <button
            type="button"
            onClick={() => {
              setMode("login")
              setError(null)
            }}
            className={`rounded-md py-1.5 text-sm font-medium transition-colors ${
              mode === "login" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("register")
              setError(null)
            }}
            className={`rounded-md py-1.5 text-sm font-medium transition-colors ${
              mode === "register" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground"
            }`}
          >
            Register
          </button>
        </div>

        <form onSubmit={onSubmit} className="mt-5 space-y-4">
          {mode === "register" && (
            <div className="grid gap-1.5">
              <label className="text-sm font-medium" htmlFor="name">
                Full Name
              </label>
              <input
                id="name"
                className="h-10 rounded-md border bg-background px-3 text-sm"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Jane Doe"
                required
              />
            </div>
          )}

          <div className="grid gap-1.5">
            <label className="text-sm font-medium" htmlFor="email">
              Email
            </label>
            <input
              id="email"
              type="email"
              className="h-10 rounded-md border bg-background px-3 text-sm"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="analyst@apt-sentinel.local"
              required
            />
          </div>

          <div className="grid gap-1.5">
            <label className="text-sm font-medium" htmlFor="password">
              Password
            </label>
            <input
              id="password"
              type="password"
              className="h-10 rounded-md border bg-background px-3 text-sm"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={mode === "register" ? "Minimum 8 characters" : "••••••••"}
              required
              minLength={mode === "register" ? 8 : 1}
            />
          </div>

          {error && (
            <div
              role="alert"
              className="rounded-md border border-destructive/50 bg-destructive/10 px-3 py-2 text-sm text-destructive"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            className="inline-flex h-10 w-full items-center justify-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
            disabled={loading}
          >
            {loading
              ? "One moment..."
              : mode === "login"
                ? "Sign in to Console"
                : "Create Account"}
          </button>
        </form>

        {process.env.NODE_ENV !== "production" && (
        <div className="mt-5 rounded-lg border bg-muted/40 p-3 text-xs text-muted-foreground space-y-2">
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium text-foreground">Development account</span>
            <button
              type="button"
              onClick={fillDemoCredentials}
              className="rounded border px-2 py-0.5 text-[11px] text-foreground hover:bg-accent"
            >
              Use Demo Credentials
            </button>
          </div>
          <div className="font-mono">
            Email: analyst@apt-sentinel.local
            <br />
            Password: Sentinel@2026!
          </div>
        </div>
        )}
      </div>
    </main>
  )
}

export default function LoginPage() {
  return (
    <Suspense fallback={null}>
      <Login />
    </Suspense>
  )
}
