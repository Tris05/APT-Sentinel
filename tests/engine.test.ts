import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { evaluateRuleAgainstEvent, matchIntel } from "../lib/detection-engine"
import { ipInCidr } from "../lib/eql"
import type { IntelIndicator, TelemetryEvent } from "../lib/types"
import { event, rule } from "./helpers"

const matches = (query: string, e: Partial<TelemetryEvent>, history: TelemetryEvent[] = []) =>
  evaluateRuleAgainstEvent(rule(query), event(e), [], history).matched

describe("query evaluation", () => {
  const cases: Array<[string, string, Partial<TelemetryEvent>, boolean]> = [
    [
      "respects parentheses around or",
      `process where (process.name == "a.exe" or process.name == "b.exe") and process.command_line : "*evil*"`,
      { processName: "a.exe", commandLine: "benign" },
      false,
    ],
    [
      "binds and tighter than or",
      `process where process.name == "a.exe" or process.name == "b.exe" and process.command_line : "*evil*"`,
      { processName: "a.exe", commandLine: "benign" },
      true,
    ],
    ["does not split on 'and' inside a string", `process where process.command_line : "*foo and bar*"`, { commandLine: "x foo and bar y" }, true],
    ["handles parentheses inside a string", `process where process.command_line : ("*(x)*", "*y*")`, { commandLine: "a (x) b" }, true],
    ["matches across line breaks", `any where message : "*foo*bar*"`, { message: "foo\nbar" }, true],
    ["negates a whole group", `process where not (process.name == "a.exe" and process.command_line : "*x*")`, { processName: "a.exe", commandLine: "y" }, true],
    ["treats a missing field as null", `process where process.parent.name == null`, { processName: "a.exe" }, true],
    ["does not match != on a missing field", `process where process.parent.name != "x.exe"`, { processName: "a.exe" }, false],
    ["evaluates cidrMatch", `network where cidrMatch(source.ip, "10.0.0.0/8")`, { category: "network", sourceIp: "10.1.2.3" }, true],
    ["rejects an address outside the range", `network where cidrMatch(source.ip, "10.0.0.0/8")`, { category: "network", sourceIp: "11.1.2.3" }, false],
    ["evaluates regex~", `process where process.command_line regex~ "ev[i1]l"`, { commandLine: "run EV1L now" }, true],
    ["evaluates /regex/", `process where process.command_line : /ev[i1]l/`, { commandLine: "evil" }, true],
    ["compares two fields", `network where bytes_out > bytes_in`, { category: "network", bytesOut: 5, bytesIn: 3 }, true],
    ["compares numbers numerically", `network where bytes_out > 1000`, { category: "network", bytesOut: 999 }, false],
    ["does not treat a numeric match as a substring", `any where event.code : 1`, { eventCode: 4104 }, false],
    ["accepts unquoted values", `process where process.name : powershell.exe`, { processName: "powershell.exe" }, true],
    ["supports ? wildcards", `process where process.name : "cmd?.exe"`, { processName: "cmd1.exe" }, true],
    ["matches process names from a full path", `process where process.name == "cmd.exe"`, { imagePath: "C:\\Windows\\System32\\cmd.exe" }, true],
    ["matches a path pattern when only the name is known", `process where process.executable : "*\\\\cmd.exe"`, { processName: "cmd.exe" }, true],
    ["ignores other categories", `registry where registry.path : "*Run*"`, { category: "file", registryPath: "x\\Run" }, false],
    ["supports a second category after or", `process where process.name == "x" or security where event.code == 1102`, { category: "security", eventCode: 1102 }, true],
    ["does not leak the header category", `process where process.name == "x" or security where event.code == 1102`, { category: "file", processName: "x" }, false],
    ["treats 4688 as process creation", `process where event.code == 1 and process.name == "x.exe"`, { eventCode: 4688, processName: "x.exe" }, true],
    ["does not treat process exit as creation", `process where event.code == 1`, { eventCode: 5, processName: "x.exe" }, false],
    ["matches accounts with or without a domain", `any where user.name == "alice"`, { userId: "CORP\\alice" }, true],
    ["never matches an invalid query", `process where (`, { processName: "x" }, false],
  ]
  for (const [name, query, e, want] of cases) {
    it(name, () => assert.equal(matches(query, e), want))
  }

  it("reads unmapped fields from the raw document", () => {
    assert.equal(matches(`any where cloud.region == "eu"`, { raw: { cloud: { region: "eu" } } }), true)
    assert.equal(matches(`any where winlog.event_data.Foo == "1"`, { raw: { EventData: { Foo: 1 } } }), true)
  })
})

describe("sequences", () => {
  const query = `sequence by user.id with maxspan=15m
    [ email where attachment.name : "*.doc*" ]
    -> [ process where process.name == "cmd.exe" ]`
  const mail = (extra: Partial<TelemetryEvent> = {}) =>
    event({ category: "email", attachmentName: "a.docm", userId: "alice", timestamp: "2026-01-01T10:00:00Z", ...extra })
  const run = { processName: "cmd.exe", userId: "CORP\\alice", timestamp: "2026-01-01T10:05:00Z" }

  it("does not fire on the last stage alone", () => assert.equal(matches(query, run), false))
  it("does not fire on the first stage alone", () => assert.equal(matches(query, mail()), false))
  it("fires when the stages happen in order", () => assert.equal(matches(query, run, [mail()]), true))
  it("requires the same user", () => assert.equal(matches(query, run, [mail({ userId: "bob" })]), false))
  it("respects maxspan", () => {
    assert.equal(matches(query, run, [mail({ timestamp: "2026-01-01T09:00:00Z" })]), false)
  })
  it("rejects stages in the wrong order", () => {
    assert.equal(matches(query, run, [mail({ timestamp: "2026-01-01T10:06:00Z" })]), false)
  })
  it("reports every contributing event", () => {
    const first = mail()
    const last = event(run)
    const result = evaluateRuleAgainstEvent(rule(query), last, [], [first])
    assert.deepEqual(result.eventIds, [first.id, last.id])
    assert.equal(result.matchedClauses.length, 2)
  })
  it("requires three stages in order", () => {
    const three = `sequence by host.id [any where message : "one"] [any where message : "two"] [any where message : "three"]`
    const at = (message: string, minute: number) => event({ message, timestamp: `2026-01-01T10:0${minute}:00Z` })
    assert.equal(matches(three, at("three", 3), [at("one", 1), at("two", 2)]), true)
    assert.equal(matches(three, at("three", 3), [at("two", 1), at("one", 2)]), false)
  })
})

describe("threat intelligence matching", () => {
  const ioc = (type: IntelIndicator["type"], value: string): IntelIndicator => ({
    id: value,
    source: "OTX",
    type,
    value,
    title: "t",
    description: "d",
    severity: "high",
    relatedApts: [],
    fetchedAt: "2026-01-01T00:00:00Z",
  })
  const hit = (e: Partial<TelemetryEvent>, i: IntelIndicator) => matchIntel(event(e), [i]).length === 1

  it("matches whole IP addresses only", () => {
    assert.equal(hit({ destinationIp: "1.2.3.4" }, ioc("ip", "1.2.3.4")), true)
    assert.equal(hit({ message: "to 1.2.3.4:443." }, ioc("ip", "1.2.3.4")), true)
    assert.equal(hit({ destinationIp: "11.2.3.4" }, ioc("ip", "1.2.3.4")), false)
    assert.equal(hit({ destinationIp: "1.2.3.45" }, ioc("ip", "1.2.3.4")), false)
  })
  it("matches domains and their subdomains", () => {
    assert.equal(hit({ destinationDomain: "c2.evil.com" }, ioc("domain", "evil.com")), true)
    assert.equal(hit({ destinationDomain: "notevil.com" }, ioc("domain", "evil.com")), false)
    assert.equal(hit({ destinationDomain: "evil.com.au" }, ioc("domain", "evil.com")), false)
  })
  it("matches hashes", () => assert.equal(hit({ fileHash: "AABB" }, ioc("hash", "aabb")), true))
})

describe("ipInCidr", () => {
  it("handles IPv6 and mixed families", () => {
    assert.equal(ipInCidr("fe80::1", "fe80::/10"), true)
    assert.equal(ipInCidr("2001:db8::1", "fe80::/10"), false)
    assert.equal(ipInCidr("10.0.0.1", "::/0"), false)
    assert.equal(ipInCidr("999.0.0.1", "0.0.0.0/0"), false)
  })
})
