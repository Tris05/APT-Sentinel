import type React from "react"
import type { Metadata } from "next"
import "./globals.css"
import { Suspense } from "react"

// Use system fonts to avoid network dependency during build
// Tailwind's font-sans / font-mono will fall back to system stack

export const metadata: Metadata = {
  title: "APT Sentinel",
  description: "Advanced Persistent Threat Detection and Response Platform",
  generator: "Next.js",
}

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode
}>) {
  return (
    <html lang="en" className="antialiased">
      <body className="font-sans">
        <Suspense fallback={null}>{children}</Suspense>
      </body>
    </html>
  )
}
