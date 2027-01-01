import { dataDir } from "./isolated-env"
import assert from "node:assert/strict"
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { after, beforeEach, describe, it } from "node:test"
import { buildIndex, loadBlocklists, matchBlocklists, type Blocklist } from "../lib/blocklists"
import { addCollector, findCollector } from "../lib/collectors"
import { matchIntel } from "../lib/detection-engine"
import { cleanUpEvents, EventQueryError, searchEvents } from "../lib/event-log"
import { explainerIdle, explainerStatus, queueExplanation } from "../lib/explainer"
import { ingestEvents } from "../lib/ingest"
import { runIntelPull } from "../lib/jobs"
import { normalizeEvent } from "../lib/normalize"
import { cleanIndicator } from "../lib/open-feeds"
import { readStore, updateStore } from "../lib/store"
import type { IntelIndicator, IntelSource } from "../lib/types"
import { event } from "./helpers"

const realFetch = globalThis.fetch
const actor = "tester"
const noNetwork = () => Promise.reject(new Error("network is disabled in tests"))

after(async () => {
  globalThis.fetch = realFetch
  await rm(dataDir, { recursive: true, force: true })
})
beforeEach(async () => {
  await explainerIdle()
  globalThis.fetch = noNetwork
  process.env.OLLAMA_URL = "off"
  await rm(dataDir, { recursive: true, force: true })
})

const list = (source: IntelSource, type: "ip" | "domain", groups: Record<string, string[]>): Blocklist => ({
  source, type, severity: "medium", fetchedAt: "2026-01-01T00:00:00Z", groups,
})

describe("indicator cleaning", () => {
  it("rejects values that would match everything or nothing", () => {
    for (const [type, value] of [
      ["ip", "10.0.0.1"], ["ip", "8.8.8.8"], ["ip", "999.1.1.1"], ["ip", "1.2.3"], ["domain", "google.com"], ["domain", "com"],
      ["domain", "not a domain"], ["hash", "abc"], ["url", "javascript:alert(1)"], ["cve", "CVE-1"],
    ] as Array<[IntelIndicator["type"], string]>) {
      assert.equal(cleanIndicator(type, value), null, `${type} ${value}`)
    }
    assert.equal(cleanIndicator("domain", " Evil.Example-Site.COM. "), "evil.example-site.com")
    assert.equal(cleanIndicator("hash", "A".repeat(64)), "a".repeat(64))
  })
})

describe("blocklists", () => {
  const index = buildIndex({
    Spamhaus: list("Spamhaus", "ip", { "": ["203.0.112.0/22", "198.18.0.0/15"] }),
    IPsum: list("IPsum", "ip", { "": ["45.9.148.1"] }),
    Maltrail: list("Maltrail", "domain", { apt_apt28: ["bad-site.net"], lummac2: ["steal.cyou"] }),
  })
  const names = (extra: Parameters<typeof event>[0]) =>
    matchBlocklists(event(extra), index).map((h) => `${h.indicator.source}:${h.indicator.value}:${h.raisesAlert}`)

  it("matches addresses inside a listed network and not next to it", () => {
    assert.deepEqual(names({ destinationIp: "203.0.115.255" }), ["Spamhaus:203.0.115.255:true"])
    assert.deepEqual(names({ destinationIp: "203.0.116.0" }), [])
    assert.deepEqual(names({ destinationIp: "198.19.255.1" }), ["Spamhaus:198.19.255.1:true"])
    assert.deepEqual(names({ destinationIp: "45.9.148.10" }), [])
  })

  it("matches subdomains, and hosts inside command lines", () => {
    assert.deepEqual(names({ destinationDomain: "cdn.Bad-Site.net" }), ["Maltrail:bad-site.net:true"])
    assert.deepEqual(names({ destinationDomain: "notbad-site.net" }), [])
    assert.deepEqual(names({ commandLine: "curl https://user@steal.cyou:8443/x" }), ["Maltrail:steal.cyou:true"])
    assert.deepEqual(names({ commandLine: "iwr http://45.9.148.1/a" }), ["IPsum:45.9.148.1:true"])
  })

  it("does not alert on a known scanner unless it signed in", () => {
    assert.deepEqual(names({ sourceIp: "45.9.148.1" }), ["IPsum:45.9.148.1:false"])
    assert.deepEqual(names({ sourceIp: "45.9.148.1", eventCode: 4624 }), ["IPsum:45.9.148.1:true"])
  })

  it("names the attacker behind a domain", () => {
    const [hit] = matchBlocklists(event({ destinationDomain: "bad-site.net" }), index)
    assert.deepEqual([hit.indicator.relatedApts, hit.indicator.severity], [["apt28"], "high"])
  })
})

describe("link indicators", () => {
  const link = (value: string) =>
    ({ id: value, source: "OpenPhish", type: "url", value, title: "", description: "", severity: "high", relatedApts: [], fetchedAt: "" }) as IntelIndicator

  it("matches the page itself, and the whole site only when the whole site is listed", () => {
    const page = [link("https://shop.example/login/")]
    assert.equal(matchIntel(event({ url: "https://shop.example/login?x=1" }), page).length, 1)
    assert.equal(matchIntel(event({ url: "https://shop.example/logins" }), page).length, 0)
    assert.equal(matchIntel(event({ destinationDomain: "shop.example" }), page).length, 0)
    assert.equal(matchIntel(event({ destinationDomain: "phish.example" }), [link("https://phish.example/")]).length, 1)
  })
})

describe("free feeds", () => {
  const uuid = (n: number) => `00000000-0000-0000-0000-00000000000${n}`
  const today = new Date().toISOString().slice(0, 10)
  let requests: string[] = []

  function mockFeeds(overrides: Record<string, string> = {}) {
    requests = []
    const manifest = {
      [uuid(1)]: { info: "OSINT - Sofacy phishing", date: "2015-01-01", timestamp: "1" },
      [uuid(2)]: { info: "Maltrail IOC for today", date: today, timestamp: "2" },
      [uuid(3)]: { info: "KRVTZ-NET IDS alerts", date: today, timestamp: "3" },
      [uuid(4)]: { info: "New loader", date: today, timestamp: "4" },
    }
    const attributes: Record<string, unknown[]> = {
      [uuid(1)]: [
        { type: "ip-dst", value: "45.1.1.1", to_ids: true },
        { type: "filename|sha256", value: `x.exe|${"b".repeat(64)}`, to_ids: true },
      ],
      [uuid(2)]: [
        { type: "domain", value: "one.example.net", to_ids: true, comment: "apt_kimsuky" },
        { type: "url", value: "https://api.github.com/x", to_ids: false },
      ],
      [uuid(3)]: [{ type: "ip-src", value: "45.3.3.3", to_ids: true }],
      [uuid(4)]: [
        { type: "domain|ip", value: "loader.example.org|45.4.4.4", to_ids: true },
        { type: "md5", value: "c".repeat(32), to_ids: false },
        { type: "domain", value: "github.com", to_ids: true },
      ],
    }
    const pages: Record<string, string> = {
      "manifest.json": JSON.stringify(manifest),
      "ioclist.domain": "# comment\nbv.example.com # domain - Volt Typhoon activity (12)\n",
      "ioclist.": "# comment\n",
      "openphish.com": "https://phish.example/a\nnot a link\n",
      "drop_v4": '{"cidr":"203.0.112.0/22","sblid":"x"}\n{"type":"metadata"}\n',
      ipsum: "45.9.148.1\n10.0.0.1\n",
      emergingthreats: "45.9.148.2\n",
      ...overrides,
    }
    for (const [id, items] of Object.entries(attributes)) pages[id] = JSON.stringify({ Event: { Attribute: items } })
    globalThis.fetch = async (input) => {
      const url = String(input)
      requests.push(url)
      const key = Object.keys(pages).find((k) => url.includes(k))
      return key ? new Response(pages[key]) : new Response("down", { status: 503 })
    }
  }

  it("reads every format, and drops what is unusable or too old", async () => {
    mockFeeds()
    const result = await runIntelPull(actor)
    assert.deepEqual(
      result.sourcesSucceeded.sort(),
      ["Botvrij", "CIRCL", "EmergingThreats", "IPsum", "Maltrail", "OpenPhish", "Spamhaus"],
    )
    const { intelIndicators } = await readStore()
    const values = (source: string) => intelIndicators.filter((i) => i.source === source).map((i) => i.value).sort()
    assert.deepEqual(values("CIRCL"), ["b".repeat(64), "loader.example.org"], "an address from 2015 is left out")
    assert.deepEqual(intelIndicators.find((i) => i.type === "hash")?.relatedApts, ["apt28"])
    assert.deepEqual(intelIndicators.find((i) => i.source === "Botvrij")?.relatedApts, ["volt-typhoon"])
    assert.deepEqual(values("OpenPhish"), ["https://phish.example/a"])
    const { file } = await loadBlocklists()
    assert.deepEqual(file.IPsum?.groups, { "": ["45.9.148.1"] })
    assert.deepEqual(file.Maltrail?.groups, { apt_kimsuky: ["one.example.net"] })
    assert.equal(result.blocklistEntries, 4)
  })

  it("does not download unchanged reports again, and keeps them", async () => {
    mockFeeds()
    await runIntelPull(actor)
    mockFeeds()
    await runIntelPull(actor)
    assert.equal(requests.filter((url) => url.includes(uuid(1)) || url.includes(uuid(2))).length, 0)
    assert.equal((await readStore()).intelIndicators.filter((i) => i.source === "CIRCL").length, 2)
    assert.ok((await loadBlocklists()).file.Maltrail)
  })

  it("keeps the stored list when a feed comes back empty", async () => {
    mockFeeds()
    await runIntelPull(actor)
    mockFeeds({ ipsum: "<html>maintenance</html>", "openphish.com": "" })
    const result = await runIntelPull(actor)
    assert.ok(result.errors.some((e) => e.startsWith("IPsum")) && result.errors.some((e) => e.startsWith("OpenPhish")))
    assert.ok((await loadBlocklists()).file.IPsum)
    assert.equal((await readStore()).intelIndicators.filter((i) => i.source === "OpenPhish").length, 1)
  })

  it("does not contact a feed that is switched off", async () => {
    await updateStore((s) => void (s.intelFeeds = { IPsum: false }))
    mockFeeds()
    await runIntelPull(actor)
    assert.ok(!requests.some((url) => url.includes("ipsum")))
  })

  it("raises an alert when a listed address is contacted", async () => {
    mockFeeds()
    await runIntelPull(actor)
    const result = await ingestEvents([{ category: "network", deviceId: "WS1", processName: "x.exe", destinationIp: "203.0.113.7" }], { actor })
    assert.match(result.detections[0].ruleTitle!, /203\.0\.113\.7/)
    assert.equal((await ingestEvents([{ category: "network", deviceId: "WS1", sourceIp: "45.9.148.1", destinationIp: "10.0.0.5" }], { actor })).detectionsTriggered, 0)
  })
})

describe("repeated activity", () => {
  const encoded = { category: "process", deviceId: "WS1", eventCode: 1, processName: "powershell.exe", commandLine: "powershell -enc AAA" }

  it("adds to the open detection instead of raising another", async () => {
    const first = await ingestEvents([encoded, encoded], { actor })
    assert.ok(first.detectionsTriggered > 0)
    assert.equal(first.repeatedDetections, first.detectionsTriggered)
    const again = await ingestEvents([encoded], { actor })
    assert.equal(again.detectionsTriggered, 0)
    const { detections } = await readStore()
    assert.equal(detections.length, first.detectionsTriggered)
    assert.ok(detections.every((d) => d.occurrences === 3 && d.lastSeenAt))
  })

  it("raises a new one for another command, another host, or after it was resolved", async () => {
    const count = (await ingestEvents([encoded], { actor })).detectionsTriggered
    assert.equal((await ingestEvents([{ ...encoded, commandLine: "powershell -enc BBB" }], { actor })).detectionsTriggered, count)
    assert.equal((await ingestEvents([{ ...encoded, deviceId: "WS2" }], { actor })).detectionsTriggered, count)
    await updateStore((s) => s.detections.forEach((d) => (d.status = "Resolved")))
    assert.equal((await ingestEvents([encoded], { actor })).detectionsTriggered, count)
  })
})

describe("AI explanations", () => {
  const encoded = { category: "process", deviceId: "WS1", eventCode: 1, processName: "powershell.exe", commandLine: "powershell -enc AAA" }
  let prompts: Array<{ model: string; messages: Array<{ content: string }> }> = []

  function mockOllama(answer: () => Response | Promise<Response>) {
    process.env.OLLAMA_URL = `http://ollama.test:${Math.floor(Math.random() * 1e9)}`
    prompts = []
    globalThis.fetch = async (input, init) => {
      if (String(input).endsWith("/api/tags")) {
        return Response.json({ models: [{ name: "nomic-embed-text:latest" }, { name: "llama3:latest", details: { family: "llama" } }] })
      }
      prompts.push(JSON.parse(String(init?.body)))
      return answer()
    }
  }
  const settled = async () => {
    await new Promise((resolve) => setTimeout(resolve, 20))
    await explainerIdle()
  }

  it("saves the alert first and adds the explanation later", async () => {
    let release = () => {}
    const gate = new Promise<void>((resolve) => (release = resolve))
    mockOllama(async () => {
      await gate
      return Response.json({ message: { content: "<think>hmm</think>Someone ran a hidden command." } })
    })
    const { detections } = await ingestEvents([encoded], { actor })
    assert.equal((await readStore()).detections.length, detections.length)
    assert.ok((await readStore()).detections.every((d) => d.summary && !d.aiSummary))
    release()
    await settled()
    const stored = (await readStore()).detections
    assert.ok(stored.every((d) => d.aiSummary === "Someone ran a hidden command." && d.aiModel === "llama3:latest" && d.summary))
    assert.equal(prompts[0].model, "llama3:latest", "an embedding model cannot write text")
    assert.match(prompts[0].messages[1].content, /powershell -enc AAA/)
  })

  it("reports a failure and can try again", async () => {
    mockOllama(() => new Response("no", { status: 500 }))
    const { detections } = await ingestEvents([encoded], { actor })
    await settled()
    const id = detections[0].id
    assert.match((await explainerStatus()).errors[id], /HTTP 500/)
    mockOllama(() => Response.json({ message: { content: "Fine." } }))
    assert.equal(queueExplanation(id), true)
    await settled()
    assert.equal((await readStore()).detections.find((d) => d.id === id)?.aiSummary, "Fine.")
    assert.equal((await explainerStatus()).errors[id], undefined)
  })

  it("does nothing without a model", async () => {
    await ingestEvents([encoded], { actor })
    await settled()
    assert.equal((await explainerStatus()).available, false)
    assert.ok((await readStore()).detections.every((d) => !d.aiSummary))
  })
})

describe("event archive", () => {
  const make = (id: number, extra: object = {}) => ({
    id: `e${id}`, category: "process", deviceId: "WS1", processName: "cmd.exe", imagePath: "C:\\Windows\\System32\\cmd.exe",
    timestamp: `2026-01-0${1 + (id % 3)}T10:00:0${id % 10}.000Z`, ...extra,
  })

  it("finds events by text and by query, newest first", async () => {
    await ingestEvents([make(1), make(2, { processName: "whoami.exe", userId: "alice" }), make(3, { category: "dns", destinationDomain: "a.example" })], { actor })
    const ids = async (query: string, extra = {}) => (await searchEvents({ query, ...extra })).events.map((e) => e.id)
    assert.deepEqual(await ids(""), ["e2", "e1", "e3"])
    assert.deepEqual(await ids("ALICE whoami"), ["e2"])
    assert.deepEqual(await ids('"windows\\system32\\cmd.exe"'), ["e2", "e1", "e3"])
    assert.deepEqual(await ids("deviceId"), [], "field names are not content")
    assert.deepEqual(await ids('process where process.name == "whoami.exe"'), ["e2"])
    assert.deepEqual(await ids("", { category: "dns" }), ["e3"])
    assert.deepEqual(await ids("", { since: "2026-01-02T00:00:00Z" }), ["e2", "e1"])
  })

  it("pages without losing or repeating events that share a time", async () => {
    await ingestEvents(Array.from({ length: 25 }, (_, i) => ({ ...make(1), id: `same-${i}` })), { actor })
    const seen: string[] = []
    let cursor: string | undefined
    do {
      const page = await searchEvents({ limit: 10, cursor })
      seen.push(...page.events.map((e) => e.id))
      cursor = page.nextCursor
    } while (cursor)
    assert.equal(seen.length, 25)
    assert.equal(new Set(seen).size, 25)
  })

  it("stores an event once, even when a whole log is sent again", async () => {
    const all = Array.from({ length: 1500 }, (_, i) => ({ ...make(1), id: `PC:Sysmon:${i}` }))
    for (let i = 0; i < all.length; i += 500) await ingestEvents(all.slice(i, i + 500), { actor })
    const again = await ingestEvents(all.slice(0, 500), { actor })
    assert.deepEqual([again.evaluatedEvents, again.duplicateEvents], [0, 500])
    assert.equal((await readStore()).telemetryTotal, 1500)
    const lines = (await readFile(path.join(dataDir, "events", "2026-01-02.ndjson"), "utf-8")).trim().split("\n")
    assert.equal(lines.length, 1500)
  })

  it("stores an event once when two requests carry it at the same time", async () => {
    const batch = Array.from({ length: 50 }, (_, i) => ({ ...make(1), id: `p${i}` }))
    const results = await Promise.all([ingestEvents(batch, { actor }), ingestEvents(batch, { actor })])
    assert.deepEqual(results.map((r) => r.evaluatedEvents).sort((a, b) => a - b), [0, 50])
  })

  it("keeps track across more days than it holds in memory", async () => {
    const days = Array.from({ length: 12 }, (_, i) => ({ ...make(1), id: `d${i}`, timestamp: new Date(Date.now() - i * 86_400_000).toISOString() }))
    await ingestEvents(days, { actor })
    await updateStore((s) => void (s.telemetryEvents = []))
    assert.equal((await ingestEvents(days, { actor })).evaluatedEvents, 0)
  })

  it("lists an event once when an older version stored it twice", async () => {
    await ingestEvents([make(1), make(2)], { actor })
    const file = path.join(dataDir, "events", "2026-01-02.ndjson")
    await writeFile(file, (await readFile(file, "utf-8")).repeat(2))
    assert.deepEqual((await searchEvents({})).events.map((e) => e.id), ["e2", "e1"])
  })

  it("explains a query it cannot run", async () => {
    await assert.rejects(searchEvents({ query: 'process where process.name == "a' }), EventQueryError)
    await assert.rejects(searchEvents({ query: "sequence by host.id [process where true] [process where true]" }), EventQueryError)
  })

  it("deletes days past the retention period and nothing else", async () => {
    const dir = path.join(dataDir, "events")
    await mkdir(dir, { recursive: true })
    for (const name of ["2026-01-30.ndjson", "2026-01-20.ndjson", "2026-01-01.ndjson", "notes.txt"]) await writeFile(path.join(dir, name), "x\n")
    await cleanUpEvents(Date.parse("2026-01-31T00:00:00Z"))
    assert.deepEqual((await readdir(dir)).sort(), ["2026-01-20.ndjson", "2026-01-30.ndjson", "notes.txt"])
  })
})

describe("collectors", () => {
  it("accepts only its own token, and counts what it sends", async () => {
    const { token, collector } = await updateStore((s) => addCollector(s, "PC", actor))
    assert.equal((await findCollector(token))?.id, collector.id)
    assert.equal(await findCollector(`${token}x`), null)
    assert.equal(await findCollector(""), null)
    assert.ok(!JSON.stringify(await readStore()).includes(token), "the token itself is never stored")

    const logs = (await readStore()).syncLogs.length
    await ingestEvents([{ category: "process", processName: "calc.exe" }], { actor, collectorId: collector.id })
    await ingestEvents([], { actor, collectorId: collector.id })
    const store = await readStore()
    assert.equal(store.collectors![0].eventCount, 1)
    assert.ok(store.collectors![0].lastSeenAt)
    assert.equal(store.syncLogs.length, logs, "quiet batches stay out of the activity log")
  })

  it("reads a Windows Security process event as the collector sends it", () => {
    const { event: parsed } = normalizeEvent({
      "@timestamp": "2026-01-01T00:00:00.0000000Z",
      event: { id: "PC:Security:7", code: 4688, provider: "Microsoft-Windows-Security-Auditing" },
      host: { name: "PC" },
      winlog: {
        channel: "Security",
        event_data: { NewProcessName: "C:\\Windows\\System32\\cmd.exe", ParentProcessName: "C:\\Windows\\explorer.exe", CommandLine: "cmd /c x", SubjectUserName: "alice" },
      },
    })
    assert.equal(parsed?.id, "PC:Security:7")
    assert.deepEqual(
      [parsed?.category, parsed?.processName, parsed?.parentProcessName, parsed?.parentImagePath, parsed?.userId],
      ["process", "cmd.exe", "explorer.exe", "C:\\Windows\\explorer.exe", "alice"],
    )
  })
})
