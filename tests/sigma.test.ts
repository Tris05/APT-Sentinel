import assert from "node:assert/strict"
import { describe, it } from "node:test"
import { evaluateRuleAgainstEvent } from "../lib/detection-engine"
import {
  attributionFromTags,
  compileElkToSigma,
  compileSigmaToElk,
  validateElkQuery,
  validateSigmaYaml,
} from "../lib/sigma-converter"
import type { TelemetryEvent } from "../lib/types"
import { event, rule } from "./helpers"

const sigma = (detection: string, logsource = "{category: process_creation, product: windows}") =>
  `title: T\nlogsource: ${logsource}\ndetection:\n${detection.replace(/^/gm, "  ")}`

function sigmaMatches(yamlText: string, e: Partial<TelemetryEvent>): boolean {
  const compiled = compileSigmaToElk(yamlText)
  assert.deepEqual(compiled.errors, [])
  assert.deepEqual(validateElkQuery(compiled.output).errors, [], compiled.output)
  return evaluateRuleAgainstEvent(rule(compiled.output), event(e), []).matched
}

describe("Sigma to Elastic", () => {
  it("matches parent and child images", () => {
    const text = sigma(`sel:\n  ParentImage|endswith: '\\winword.exe'\n  Image|endswith: '\\powershell.exe'\ncondition: sel`)
    assert.equal(sigmaMatches(text, { processName: "powershell.exe", parentProcessName: "winword.exe" }), true)
    assert.equal(sigmaMatches(text, { processName: "powershell.exe", parentProcessName: "explorer.exe" }), false)
  })
  it("applies filters, quantifiers and grouping", () => {
    const text = sigma(
      `sel_a:\n  Image|endswith: '\\a.exe'\nsel_b:\n  CommandLine|contains: evil\nfilter:\n  User: SYSTEM\ncondition: 1 of sel_* and not filter`,
    )
    assert.equal(sigmaMatches(text, { processName: "a.exe", userId: "bob" }), true)
    assert.equal(sigmaMatches(text, { processName: "a.exe", userId: "SYSTEM" }), false)
  })
  it("requires every value with |all", () => {
    const text = sigma(`sel:\n  CommandLine|contains|all: [one, two]\ncondition: sel`)
    assert.equal(sigmaMatches(text, { commandLine: "one two" }), true)
    assert.equal(sigmaMatches(text, { commandLine: "one" }), false)
  })
  it("expands windash", () => {
    const text = sigma(`sel:\n  CommandLine|contains|windash: ' -enc '\ncondition: sel`)
    assert.equal(sigmaMatches(text, { commandLine: "powershell /enc AAA" }), true)
  })
  it("supports numeric, cidr, exists and null", () => {
    const text = sigma(
      `sel:\n  DestinationPort|gt: 1000\n  DestinationIp|cidr: 10.0.0.0/8\n  SourceIp|exists: true\n  User: null\ncondition: sel`,
      "{category: network_connection, product: windows}",
    )
    const base = { category: "network" as const, destinationIp: "10.1.1.1", sourceIp: "10.0.0.2" }
    assert.equal(sigmaMatches(text, { ...base, destinationPort: 4444 }), true)
    assert.equal(sigmaMatches(text, { ...base, destinationPort: 80 }), false)
    assert.equal(sigmaMatches(text, { ...base, destinationPort: 4444, userId: "bob" }), false)
  })
  it("supports regular expressions with quotes and escapes", () => {
    const text = sigma(`sel:\n  CommandLine|re: 'a{2,}\\s"x"'\ncondition: sel`)
    assert.equal(sigmaMatches(text, { commandLine: 'aaa "x"' }), true)
    assert.equal(sigmaMatches(text, { commandLine: 'a "x"' }), false)
  })
  it("reads algorithms out of the Hashes field", () => {
    const text = sigma(`sel:\n  Hashes|contains: 'SHA256=ABCDEF'\ncondition: sel`)
    assert.equal(sigmaMatches(text, { fileHash: "abcdef" }), true)
  })
  it("matches keyword lists against the message", () => {
    const text = sigma(`keywords:\n  - mimikatz\n  - sekurlsa\ncondition: keywords`, "{product: windows, service: security}")
    assert.equal(sigmaMatches(text, { category: "security", message: "ran sekurlsa::logonpasswords" }), true)
  })
  it("keeps a service filter outside an or condition", () => {
    const text = sigma(`a:\n  EventID: 1\nb:\n  EventID: 2\ncondition: a or b`, "{product: windows, service: system}")
    const e = { category: "security" as const, eventCode: 1 }
    assert.equal(sigmaMatches(text, { ...e, raw: { winlog: { channel: "Application" } } }), false)
    assert.equal(sigmaMatches(text, { ...e, raw: { winlog: { channel: "System" } } }), true)
  })

  const refused: Record<string, string> = {
    aggregations: sigma(`sel:\n  Image: a\ncondition: sel | count() > 5`),
    "unsupported modifiers": sigma(`sel:\n  CommandLine|base64offset|contains: a\ncondition: sel`),
    "unknown blocks": sigma(`sel:\n  Image: a\ncondition: other`),
    "malformed conditions": sigma(`sel:\n  Image: a\ncondition: sel and`),
    "empty blocks": sigma(`sel: {}\ncondition: sel`),
  }
  for (const [name, text] of Object.entries(refused)) {
    it(`refuses ${name} instead of changing the rule's meaning`, () => {
      assert.equal(compileSigmaToElk(text).success, false)
      assert.equal(validateSigmaYaml(text).valid, false)
    })
  }
})

describe("Elastic to Sigma", () => {
  const events: Array<Partial<TelemetryEvent>> = [
    { processName: "a.exe", commandLine: "run evil", userId: "bob" },
    { processName: "a.exe", commandLine: "run evil", userId: "SYSTEM" },
    { processName: "b.exe", commandLine: "other", userId: "bob" },
    { processName: "c.exe", commandLine: "run evil good", userId: "bob" },
    { processName: "aa.exe", commandLine: "x" },
  ]
  const queries = [
    `process where process.name == "a.exe"`,
    `process where process.name in ("a.exe", "b.exe") and process.command_line : "*evil*"`,
    `process where process.name == "a.exe" or process.name == "b.exe"`,
    `process where (process.name == "a.exe" or process.name == "c.exe") and not user.name == "SYSTEM"`,
    `process where process.command_line : "*evil*" and not process.name == "a.exe" and not process.command_line : "*good*"`,
    `process where process.command_line : ("*evil*", "other") and process.name != "c.exe"`,
    `process where not (process.name == "a.exe" and user.name == "bob")`,
    `process where process.command_line : "*run*" and process.command_line : "*good*"`,
  ]
  for (const query of queries) {
    it(`round-trips ${query}`, () => {
      const reversed = compileElkToSigma(query)
      assert.deepEqual(reversed.errors, [])
      for (const e of events) {
        const original = evaluateRuleAgainstEvent(rule(query), event(e), []).matched
        assert.equal(sigmaMatches(reversed.output, e), original, `${JSON.stringify(e)}\n${reversed.output}`)
      }
    })
  }
  it("refuses sequences and field comparisons", () => {
    assert.equal(compileElkToSigma(`sequence [any where event.code == 1] [any where event.code == 2]`).success, false)
    assert.equal(compileElkToSigma(`network where bytes_out > bytes_in`).success, false)
  })
})

describe("query validation", () => {
  const invalid = [
    "",
    "process where",
    `process where process.name = "a"`,
    `process where process.name == `,
    `process where (process.name == "a"`,
    `process where process.name == "a")`,
    `process where process.name == "a`,
    `process where process.name == "a" and`,
    `proces where process.name == "a"`,
    `process where process.name == "a" process.name == "b"`,
    `just some words`,
  ]
  for (const query of invalid) {
    it(`rejects ${JSON.stringify(query)}`, () => assert.equal(validateElkQuery(query).valid, false))
  }
  it("accepts raw Windows paths", () => {
    assert.equal(validateElkQuery(`file where file.path : "C:\\Windows\\Temp\\*"`).valid, true)
  })
})

it("reads phase and actor from old and new ATT&CK tag styles", () => {
  assert.deepEqual(attributionFromTags(["attack.privilege_escalation", "attack.g0016"]), {
    phaseId: "privilege-escalation",
    aptId: "apt29",
  })
  assert.equal(attributionFromTags(["attack.t1059", "attack.initial-access"]).phaseId, "initial-access")
})
