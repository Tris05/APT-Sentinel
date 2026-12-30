"use client"

import { useCallback, useEffect, useRef, useState } from "react"
import { Bell } from "lucide-react"
import { ActionButton } from "@/components/dashboard/ui"
import { api } from "@/lib/client-api"
import { cn } from "@/lib/utils"

interface NotificationItem {
  id: string
  title: string
  ruleTitle?: string
  deviceId: string
  confidence: number
  createdAt: string
  unread: boolean
}

const POLL_MS = 15_000
const DESKTOP_KEY = "apt-sentinel-desktop-alerts"
/** More than this at once becomes a single summary. */
const MAX_POPUPS = 3

type DesktopState = "unsupported" | "blocked" | "off" | "on"

function readDesktopState(): DesktopState {
  if (typeof Notification === "undefined" || !window.isSecureContext) return "unsupported"
  if (Notification.permission === "denied") return "blocked"
  return Notification.permission === "granted" && localStorage.getItem(DESKTOP_KEY) === "on" ? "on" : "off"
}

export function NotificationBell({ onOpen }: { onOpen: () => void }) {
  const [items, setItems] = useState<NotificationItem[]>([])
  const [unread, setUnread] = useState(0)
  const [expanded, setExpanded] = useState(false)
  const [desktop, setDesktop] = useState<DesktopState>("unsupported")
  const announcedUntil = useRef<string | null>(null)
  const container = useRef<HTMLDivElement>(null)
  const openDetections = useRef(onOpen)
  openDetections.current = onOpen

  const show = useCallback((title: string, body: string, tag: string) => {
    const popup = new Notification(title, { body, tag, icon: "/icon.svg" })
    popup.onclick = () => {
      window.focus()
      openDetections.current()
      popup.close()
    }
  }, [])

  const load = useCallback(async () => {
    const { data } = await api<{ items: NotificationItem[]; unread: number }>("/api/notifications")
    if (!data) return
    setItems(data.items)
    setUnread(data.unread)

    // The first load only sets the starting point, so old alerts do not pop up again.
    const newest = data.items[0]?.createdAt ?? ""
    const since = announcedUntil.current
    announcedUntil.current = since && since > newest ? since : newest
    if (since === null || readDesktopState() !== "on") return
    const fresh = data.items.filter((item) => item.createdAt > since)
    if (fresh.length > MAX_POPUPS) {
      show(`${fresh.length} new detections`, fresh.slice(0, 3).map((item) => item.title).join(", "), "summary")
    } else {
      for (const item of fresh) show(item.title, `${item.deviceId}, ${item.confidence}% confidence`, item.id)
    }
  }, [show])

  useEffect(() => {
    setDesktop(readDesktopState())
    void load()
    const id = setInterval(() => void load(), POLL_MS)
    return () => clearInterval(id)
  }, [load])

  useEffect(() => {
    if (!expanded) return
    const close = (event: MouseEvent | KeyboardEvent) => {
      if (event instanceof KeyboardEvent ? event.key === "Escape" : !container.current?.contains(event.target as Node)) {
        setExpanded(false)
      }
    }
    document.addEventListener("mousedown", close)
    document.addEventListener("keydown", close)
    return () => {
      document.removeEventListener("mousedown", close)
      document.removeEventListener("keydown", close)
    }
  }, [expanded])

  async function toggle() {
    const opening = !expanded
    setExpanded(opening)
    if (opening && unread > 0 && items[0]) {
      setUnread(0)
      await api("/api/notifications", { method: "POST", body: { seenAt: items[0].createdAt } })
    }
  }

  async function toggleDesktop() {
    if (desktop === "on") {
      localStorage.setItem(DESKTOP_KEY, "off")
    } else if ((await Notification.requestPermission()) === "granted") {
      localStorage.setItem(DESKTOP_KEY, "on")
      show("Desktop alerts are on", "New detections will appear here while the dashboard is open.", "enabled")
    }
    setDesktop(readDesktopState())
  }

  return (
    <div ref={container}>
      <button
        type="button"
        onClick={toggle}
        aria-expanded={expanded}
        aria-label={unread > 0 ? `Notifications, ${unread} unread` : "Notifications"}
        className="relative inline-flex h-8 w-8 items-center justify-center rounded-md border border-border hover:bg-secondary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
      >
        <Bell className="h-4 w-4" aria-hidden />
        {unread > 0 && (
          <span className="absolute -right-1.5 -top-1.5 min-w-4 rounded-full bg-primary px-1 text-center text-[10px] font-semibold leading-4 text-primary-foreground">
            {unread > 99 ? "99+" : unread}
          </span>
        )}
      </button>
      {expanded && (
        // Placed against the page header, so it stays on screen wherever the bell wraps to.
        <div className="absolute inset-x-4 top-full z-50 mt-1 rounded-md border bg-popover shadow-lg sm:left-auto sm:right-6 sm:w-80 xl:right-10">
          <div className="border-b px-3 py-2 text-sm font-medium">New detections</div>
          <ul className="max-h-80 divide-y divide-border overflow-auto">
            {items.length === 0 && <li className="p-3 text-xs text-muted-foreground">Nothing has been detected yet.</li>}
            {items.map((item) => (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => {
                    setExpanded(false)
                    onOpen()
                  }}
                  className="w-full px-3 py-2 text-left hover:bg-accent"
                >
                  <span className="flex items-start gap-2 text-xs font-medium">
                    <span
                      aria-hidden
                      className={cn("mt-1 h-1.5 w-1.5 shrink-0 rounded-full", item.unread ? "bg-primary" : "bg-transparent")}
                    />
                    <span className="min-w-0 break-words">{item.title}</span>
                  </span>
                  <span className="mt-0.5 block break-words pl-3.5 text-[11px] text-muted-foreground">
                    {item.deviceId}, {item.confidence}%, {new Date(item.createdAt).toLocaleString()}
                  </span>
                </button>
              </li>
            ))}
          </ul>
          <div className="border-t px-3 py-2 text-[11px] text-muted-foreground">
            {desktop === "blocked" && "Desktop alerts are blocked. Allow notifications for this site in your browser."}
            {desktop === "unsupported" && "Desktop alerts need a browser that supports them, on localhost or https."}
            {(desktop === "on" || desktop === "off") && (
              <div className="flex items-center justify-between gap-2">
                {desktop === "on" ? "Desktop alerts are on while the dashboard is open." : "Also show alerts on your desktop?"}
                <ActionButton className="h-7 px-2 text-[11px]" onClick={toggleDesktop}>
                  Turn {desktop === "on" ? "off" : "on"}
                </ActionButton>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
