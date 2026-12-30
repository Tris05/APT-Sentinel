import Link from "next/link"
import type { ReactNode } from "react"

export const chromeLinkClass =
  "inline-flex h-8 items-center rounded-md border border-border px-3 text-xs hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"

export function StackMark() {
  return (
    <span aria-hidden className="flex flex-col gap-[3px]">
      <span className="block h-[3px] w-4 rounded-[1px] bg-primary" />
      <span className="block h-[3px] w-3 rounded-[1px] bg-foreground" />
      <span className="block h-[3px] w-2 rounded-[1px] bg-muted-foreground" />
    </span>
  )
}

export function ConsoleChrome({
  nav,
  actions,
}: {
  nav?: ReactNode
  actions?: ReactNode
}) {
  return (
    <header className="sticky top-0 z-50 border-b border-border bg-background/85 backdrop-blur-md">
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6 py-3">
        <div className="flex min-w-0 items-center gap-4">
          <Link href="/" className="flex items-center gap-2.5">
            <StackMark />
            <span className="text-sm font-medium tracking-tight">APT Sentinel</span>
          </Link>
          {nav}
        </div>
        {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
      </div>
    </header>
  )
}
