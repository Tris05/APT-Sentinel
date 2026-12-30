import { dataDir } from "./isolated-env"
import assert from "node:assert/strict"
import { readFile, rm, writeFile } from "node:fs/promises"
import path from "node:path"
import { after, beforeEach, describe, it } from "node:test"
import { resolveElasticTarget } from "../lib/elastic"
import { FEEDS } from "../lib/feed-catalog"
import { validateGithubSource } from "../lib/feeds"
import { ingestEvents } from "../lib/ingest"
import { runGithubSync, runIntelPull } from "../lib/jobs"
import { hashPassword } from "../lib/password"
import { isSyncDue, runScheduledSync } from "../lib/scheduler"
import { readStore, updateStore } from "../lib/store"
import type { SentinelStoreData } from "../lib/types"

const file = path.join(dataDir, "sentinel-store.json")
const realFetch = globalThis.fetch
after(async () => {
  globalThis.fetch = realFetch
  await rm(dataDir, { recursive: true, force: true })
})
beforeEach(async () => {
  globalThis.fetch = () => Promise.reject(new Error("network is disabled in tests"))
  await rm(file, { force: true })
})

const actor = "tester"
const encoded = { category: "process", deviceId: "WS1", eventCode: 1, processName: "powershell.exe", commandLine: "powershell -enc AAA", userId: "alice" }

describe("store", () => {
  it("starts with rules and accounts but no activity", async () => {
    const store = await readStore()
    assert.equal(store.rules.length, 37)
    assert.equal(store.users.length, 2)
    assert.equal(store.detections.length + store.emailOutbox.length + store.telemetryTotal, 0)
  })

  it("never overwrites a store it cannot read", async () => {
    await writeFile(file, '{"version": 1, "users": [')
    await assert.rejects(readStore(), /not valid JSON/)
    await assert.rejects(updateStore(() => {}), /not valid JSON/)
    assert.equal(await readFile(file, "utf8"), '{"version": 1, "users": [')
  })

  it("does not lose concurrent updates", async () => {
    await Promise.all(Array.from({ length: 25 }, () => updateStore((s) => void s.telemetryTotal++)))
    assert.equal((await readStore()).telemetryTotal, 25)
  })

  it("keeps working after a failed update", async () => {
    await assert.rejects(updateStore(() => Promise.reject(new Error("boom"))), /boom/)
    assert.equal((await readStore()).rules.length, 37)
  })

  it("upgrades a version 1 store without losing data", async () => {
    const seed = await readStore()
    const old = {
      ...seed,
      version: 1,
      users: seed.users.map((u, i) => ({ ...u, usesDefaultPassword: undefined, passwordHash: hashPassword(i ? "changed-it" : "Sentinel@2026!") })),
      rules: [
        { ...seed.rules[0], elkQuery: "old query", status: "deprecated", confidenceModifier: 7 },
        { ...seed.rules[0], id: "manual-1", source: "manual" },
      ],
      detections: [
        { id: "D-10001", matchedClauses: [], summary: "s [Flagged FP]", phase: "execution", emailSent: true, emailOutboxId: "m1" },
        { id: "D-55555", matchedClauses: ["x"], summary: "s", phase: "Discovery", emailSent: false },
      ],
      emailOutbox: [{ id: "m1", status: "queued" }],
      telemetryTotal: undefined,
      autoSync: undefined,
      sigmaSkips: undefined,
    } as unknown as SentinelStoreData
    await writeFile(file, JSON.stringify(old))

    const store = await readStore()
    const upgraded = store.rules.find((r) => r.id === seed.rules[0].id)!
    assert.equal(upgraded.elkQuery, seed.rules[0].elkQuery)
    assert.equal(upgraded.status, "deprecated")
    assert.equal(upgraded.confidenceModifier, 7)
    assert.ok(store.rules.some((r) => r.id === "manual-1"))
    assert.equal(store.detections.length, 2)
    assert.equal(store.detections[0].dataOrigin, "demo")
    assert.equal(store.detections[0].emailSent, false, "a queued email was never sent")
    assert.equal(store.detections[0].emailStatus, "queued")
    assert.equal(store.detections[0].phase, "Execution")
    assert.equal(store.detections[1].dataOrigin, undefined)
    assert.deepEqual(store.users.map((u) => u.usesDefaultPassword), [true, false])
    assert.equal(store.autoSync.enabled, false)
  })
})

describe("ingestion", () => {
  it("creates detections with a named rule, phase and citations", async () => {
    const result = await ingestEvents([encoded], { actor })
    assert.equal(result.evaluatedEvents, 1)
    const apt29 = result.detections.find((d) => d.aptId === "apt29")!
    assert.equal(apt29.attackName, "APT29 (Cozy Bear)")
    assert.equal(apt29.phase, "Execution")
    assert.ok(apt29.ragCitations.some((c) => c.label.includes("T1059.001")))
    assert.equal(apt29.ragMode, "local-rag")
    assert.equal((await readStore()).detections.length, result.detectionsTriggered)
  })

  it("marks email as queued, not sent, without SMTP", async () => {
    const result = await ingestEvents([encoded], { actor, emailThreshold: 0 })
    assert.ok(result.emailsQueued > 0)
    assert.equal(result.emailsSent, 0)
    assert.ok(result.detections.every((d) => !d.emailSent && d.emailStatus === "queued"))
  })

  it("reports bad events and still evaluates good ones", async () => {
    const result = await ingestEvents([{ nope: 1 }, encoded], { actor })
    assert.deepEqual(result.rejected.map((r) => r.index), [0])
    assert.equal(result.evaluatedEvents, 1)
  })

  it("ignores events it has already seen", async () => {
    await ingestEvents([{ ...encoded, id: "e1" }], { actor })
    const again = await ingestEvents([{ ...encoded, id: "e1" }], { actor })
    assert.equal(again.duplicateEvents, 1)
    assert.equal(again.detectionsTriggered, 0)
  })

  it("correlates a sequence across separate requests", async () => {
    const mail = { category: "email", deviceId: "MX", attachmentName: "a.docm", macroEnabled: true, userId: "alice", timestamp: "2026-01-01T10:00:00Z" }
    const child = { category: "process", deviceId: "WS1", processName: "wscript.exe", parentProcessName: "WINWORD.EXE", userId: "CORP\\alice", timestamp: "2026-01-01T10:04:00Z" }
    assert.equal((await ingestEvents([mail], { actor })).detectionsTriggered, 0)
    const result = await ingestEvents([child], { actor })
    const phishing = result.detections.find((d) => d.aptId === "apt28")
    assert.equal(phishing?.eventIds?.length, 2)
  })

  it("raises a detection for a known-bad address even when no rule matches", async () => {
    await updateStore((s) => {
      s.intelIndicators.push({
        id: "x", source: "FeodoTracker", type: "ip", value: "203.0.113.9", title: "C2", description: "",
        severity: "high", relatedApts: [], fetchedAt: "2026-01-01T00:00:00Z",
      })
    })
    const result = await ingestEvents(
      [{ category: "network", deviceId: "WS1", processName: "chrome.exe", sourceIp: "10.0.0.1", destinationIp: "203.0.113.9" }],
      { actor },
    )
    assert.equal(result.detectionsTriggered, 1)
    assert.match(result.detections[0].ruleTitle!, /203\.0\.113\.9/)
  })
})

describe("GitHub sync", () => {
  const sigma = (id: string, condition = "sel") =>
    `title: Rule ${id}\nid: ${id}\ntags: [attack.initial-access, attack.g0016]\nlogsource: {category: process_creation, product: windows}\ndetection:\n  sel: {Image: a}\n  condition: ${condition}`

  function mockGithub(files: Record<string, { sha: string; body: string }>) {
    const downloads: string[] = []
    globalThis.fetch = async (input) => {
      const url = String(input)
      if (url.includes("/git/trees/")) {
        return Response.json({ tree: Object.entries(files).map(([p, f]) => ({ path: p, type: "blob", sha: f.sha })) })
      }
      const name = url.split("/").pop()!
      downloads.push(name)
      return new Response(files[name].body)
    }
    return downloads
  }

  it("moves on to new files, and skips unchanged and unsupported ones", async () => {
    const files = {
      "a.yml": { sha: "1", body: sigma("a") },
      "b.yml": { sha: "2", body: sigma("b", "sel | count() > 3") },
      "c.yml": { sha: "3", body: sigma("c") },
      "readme.md": { sha: "4", body: "" },
    }
    const downloads = mockGithub(files)
    const options = { repo: "o/r", directory: "rules", limit: 2, actor }

    const first = await runGithubSync(options)
    assert.deepEqual([first.addedCount, first.skipped.length, first.remaining], [1, 1, 1])
    const second = await runGithubSync(options)
    assert.deepEqual([second.addedCount, second.remaining], [1, 0])
    const third = await runGithubSync(options)
    assert.equal(third.fetchedCount, 0)
    assert.deepEqual(downloads.sort(), ["a.yml", "b.yml", "c.yml"])

    const rule = (await readStore()).rules.find((r) => r.id === "sigma-a")!
    assert.equal(rule.phaseId, "initial-access")
    assert.equal(rule.aptId, "apt29")
  })

  it("keeps an analyst's decision when a rule changes upstream", async () => {
    const files = { "a.yml": { sha: "1", body: sigma("a") } }
    mockGithub(files)
    await runGithubSync({ repo: "o/r", directory: "rules", actor })
    await updateStore((s) => {
      s.rules.find((r) => r.id === "sigma-a")!.status = "deprecated"
    })
    files["a.yml"] = { sha: "9", body: sigma("a").replace("Rule a", "Renamed") }
    const result = await runGithubSync({ repo: "o/r", directory: "rules", actor })
    assert.equal(result.updatedCount, 1)
    const rule = (await readStore()).rules.find((r) => r.id === "sigma-a")!
    assert.deepEqual([rule.title, rule.status], ["Renamed", "deprecated"])
  })

  it("rejects paths that would leave the GitHub API route", () => {
    for (const [repo, directory] of [["../x", "a"], ["a", "b"], ["a/b/c", ""], ["a/b", "../../x"], ["a/..", ""], ["a/b?x", ""]]) {
      assert.throws(() => validateGithubSource(repo, directory), `${repo} ${directory}`)
    }
    assert.deepEqual(validateGithubSource("https://github.com/a/b.git", "/rules/"), { repo: "a/b", directory: "rules" })
  })

  it("logs failures", async () => {
    await assert.rejects(runGithubSync({ actor }))
    assert.equal((await readStore()).syncLogs[0].status, "error")
  })
})

describe("threat intelligence and scheduling", () => {
  function mockIntel(ips: string[]) {
    globalThis.fetch = async (input) =>
      String(input).includes("feodo")
        ? Response.json(ips.map((ip_address) => ({ ip_address, status: "online" })))
        : new Response("down", { status: 503 })
  }

  it("drops addresses that left the feed and keeps going when one source fails", async () => {
    const only = Object.fromEntries(FEEDS.map((feed) => [feed.id, feed.id === "FeodoTracker" || feed.id === "CISA-KEV"]))
    await updateStore((store) => void (store.intelFeeds = only))
    mockIntel(["1.1.1.1", "2.2.2.2"])
    const first = await runIntelPull(actor)
    assert.deepEqual(first.sourcesSucceeded, ["FeodoTracker"])
    assert.equal(first.errors.length, 1)
    mockIntel(["2.2.2.2"])
    assert.equal((await runIntelPull(actor)).addedCount, 0)
    assert.deepEqual((await readStore()).intelIndicators.map((i) => i.value), ["2.2.2.2"])
  })

  it("runs only when enabled and due", async () => {
    assert.equal(await runScheduledSync(), false)
    await updateStore((s) => void (s.autoSync.enabled = true))
    mockIntel(["1.1.1.1"])
    assert.equal(await runScheduledSync(), true)
    assert.equal((await readStore()).intelIndicators.length, 1)
    assert.equal(await runScheduledSync(), false, "not due again yet")
  })

  it("computes when a sync is due", () => {
    const base = { enabled: true, intervalMinutes: 60, repo: "", directory: "", limit: 1, includeIntel: false }
    const now = Date.parse("2026-01-01T12:00:00Z")
    assert.equal(isSyncDue({ ...base, lastRunAt: "2026-01-01T11:00:00Z" }, now), true)
    assert.equal(isSyncDue({ ...base, lastRunAt: "2026-01-01T11:30:00Z" }, now), false)
    assert.equal(isSyncDue({ ...base, enabled: false }, now), false)
  })
})

describe("Elasticsearch target", () => {
  it("never sends the server's credentials to a custom endpoint", () => {
    process.env.ELASTICSEARCH_URL = "https://es.internal:9200/"
    process.env.ELASTICSEARCH_API_KEY = "secret"
    try {
      assert.equal(resolveElasticTarget({ allowCustom: false }).headers.Authorization, "ApiKey secret")
      const custom = resolveElasticTarget({ customUrl: "https://attacker.test", allowCustom: true })
      assert.equal(custom.headers.Authorization, undefined)
      assert.throws(() => resolveElasticTarget({ customUrl: "https://attacker.test", allowCustom: false }))
      assert.throws(() => resolveElasticTarget({ customUrl: "file:///etc/passwd", allowCustom: true }))
    } finally {
      delete process.env.ELASTICSEARCH_URL
      delete process.env.ELASTICSEARCH_API_KEY
    }
  })
})
