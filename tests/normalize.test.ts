import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { normalizeEvent } from "../lib/normalize"

const ok = (input: unknown) => {
  const result = normalizeEvent(input)
  assert.equal(result.error, undefined)
  return result.event!
}

describe("normalizeEvent", () => {
  it("accepts the documented native shape", () => {
    const e = ok({ category: "process", deviceId: "H", processName: "a.exe", eventCode: 1, timestamp: "2026-01-15T10:30:00Z" })
    assert.equal(e.category, "process")
    assert.equal(e.eventCode, 1)
    assert.equal(e.timestamp, "2026-01-15T10:30:00.000Z")
    assert.equal(e.raw, undefined)
  })

  it("reads a nested Elastic search hit", () => {
    const e = ok({
      _id: "abc",
      _index: "logs",
      _source: {
        "@timestamp": "2026-01-15T10:30:00Z",
        event: { category: ["process"], code: "1" },
        host: { name: "WS1" },
        process: { executable: "C:\\Windows\\cmd.exe", command_line: "cmd /c x", parent: { name: "winword.exe" } },
        user: { name: "alice" },
      },
    })
    assert.equal(e.id, "abc")
    assert.equal(e.deviceId, "WS1")
    assert.equal(e.processName, "cmd.exe")
    assert.equal(e.parentProcessName, "winword.exe")
    assert.equal(e.eventCode, 1)
  })

  it("does not mistake an ECS source address for a search hit", () => {
    const e = ok({ source: { ip: "10.0.0.1" }, destination: { ip: "8.8.8.8", port: 443 }, event: { category: "network" } })
    assert.equal(e.sourceIp, "10.0.0.1")
    assert.equal(e.direction, "outbound")
    assert.equal(e.destinationInternal, false)
  })

  it("reads a Winlogbeat Sysmon record", () => {
    const e = ok({
      winlog: {
        event_id: 13,
        provider_name: "Microsoft-Windows-Sysmon",
        computer_name: "WS2",
        event_data: { TargetObject: "HKLM\\Run\\x", Image: "C:\\a.exe", Details: "b.exe", UtcTime: "2026-01-15 10:30:00.123" },
      },
    })
    assert.equal(e.category, "registry")
    assert.equal(e.registryPath, "HKLM\\Run\\x")
    assert.equal(e.registryValueData, "b.exe")
    assert.equal(e.timestamp, "2026-01-15T10:30:00.123Z")
  })

  it("reads a flat Sysmon record", () => {
    const e = ok({ EventID: 1, Computer: "WS3", Image: "C:\\x\\p.exe", CommandLine: "p -a", Hashes: "MD5=AA,SHA256=BB" })
    assert.equal(e.category, "process")
    assert.equal(e.processName, "p.exe")
    assert.equal(e.fileHash, "BB")
  })

  const rejected: Record<string, unknown> = {
    "a string": "x",
    "an empty object": {},
    "an object with no telemetry": { hello: "world" },
    "an unknown category": { category: "banana", processName: "x" },
    "a bad timestamp": { category: "process", processName: "x", timestamp: "yesterday" },
    "a bad number": { category: "network", destinationIp: "1.1.1.1", destinationPort: "http" },
    "a nested value where text is expected": { category: "process", commandLine: { a: 1 } },
  }
  for (const [name, input] of Object.entries(rejected)) {
    it(`rejects ${name}`, () => assert.ok(normalizeEvent(input).error))
  }
})
