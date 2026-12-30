import type { ButtonHTMLAttributes, ReactNode } from "react"
import { cn } from "@/lib/utils"

export const inputClass =
  "h-9 w-full rounded-md border border-input bg-background px-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-50"

export function ActionButton({
  variant = "outline",
  className,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: "primary" | "outline" }) {
  return (
    <button
      type="button"
      className={cn(
        "inline-flex h-9 shrink-0 items-center whitespace-nowrap rounded-md px-3 text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50",
        variant === "primary"
          ? "bg-primary text-primary-foreground hover:bg-primary/90"
          : "border border-input hover:bg-accent",
        className,
      )}
      {...props}
    />
  )
}

export interface NoticeState {
  tone: "ok" | "warn" | "error"
  text: string
}

export function Notice({ notice }: { notice: NoticeState | null }) {
  if (!notice) return null
  return (
    <p
      role={notice.tone === "error" ? "alert" : "status"}
      className={cn(
        "rounded-md border px-3 py-2 text-xs",
        notice.tone === "ok" && "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
        notice.tone === "warn" && "border-amber-500/40 bg-amber-500/10 text-amber-200",
        notice.tone === "error" && "border-destructive/50 bg-destructive/10 text-red-300",
      )}
    >
      {notice.text}
    </p>
  )
}

export function Field({ label, children, className }: { label: string; children: ReactNode; className?: string }) {
  return (
    <label className={cn("grid gap-1 text-xs font-medium", className)}>
      {label}
      {children}
    </label>
  )
}

export function Tag({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded border border-border px-1.5 py-0.5 text-[10px] text-muted-foreground",
        className,
      )}
    >
      {children}
    </span>
  )
}
