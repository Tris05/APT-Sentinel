import type { IntelSource } from "./types"

export interface FeedInfo {
  id: IntelSource
  label: string
  description: string
  /** Detailed feeds describe each indicator. Blocklists are long lists of bare addresses or domains. */
  kind: "detailed" | "blocklist"
  defaultOn: boolean
  /** Environment variable that has to be set before the feed can be used. */
  requires?: string
}

/** Every threat feed the app can pull. Only OTX needs a key. */
export const FEEDS: FeedInfo[] = [
  { id: "CISA-KEV", label: "CISA KEV", description: "Vulnerabilities known to be exploited", kind: "detailed", defaultOn: true },
  { id: "FeodoTracker", label: "Feodo Tracker", description: "Botnet control servers", kind: "detailed", defaultOn: true },
  { id: "CIRCL", label: "CIRCL reports", description: "Published attack reports, including the tracked groups", kind: "detailed", defaultOn: true },
  { id: "Botvrij", label: "Botvrij", description: "Domains, addresses and file hashes from recent reports", kind: "detailed", defaultOn: true },
  { id: "OpenPhish", label: "OpenPhish", description: "Live phishing links", kind: "detailed", defaultOn: true },
  { id: "OTX", label: "AlienVault OTX", description: "Reports from pulses you subscribe to", kind: "detailed", defaultOn: true, requires: "OTX_API_KEY" },
  { id: "Maltrail", label: "Maltrail", description: "Malware and attacker domains, by name", kind: "blocklist", defaultOn: true },
  { id: "Spamhaus", label: "Spamhaus DROP", description: "Networks run by criminals", kind: "blocklist", defaultOn: true },
  { id: "IPsum", label: "IPsum", description: "Addresses reported by at least four other blocklists", kind: "blocklist", defaultOn: true },
  { id: "EmergingThreats", label: "Emerging Threats", description: "Compromised hosts", kind: "blocklist", defaultOn: true },
  { id: "CINS", label: "CINS Army", description: "Scanners and attackers. Noisy", kind: "blocklist", defaultOn: false },
  { id: "Blocklist.de", label: "blocklist.de", description: "Reported attack sources. Noisy", kind: "blocklist", defaultOn: false },
]

export type FeedChoices = Partial<Record<IntelSource, boolean>>

export const isFeedOn = (choices: FeedChoices | undefined, feed: FeedInfo): boolean =>
  choices?.[feed.id] ?? feed.defaultOn
