import assert from "node:assert/strict"
import { compileElkToSigma, compileSigmaToElk, validateElkQuery, validateSigmaYaml } from "../lib/sigma-converter"
import { evaluateRuleAgainstEvent } from "../lib/detection-engine"
import { testTelemetryEvents } from "./test-fixtures"
import { generateRagExplanation } from "../lib/rag-explainer"
import { hashPassword, verifyPassword } from "../lib/password"
import { signSessionToken, verifySessionToken } from "../lib/session"
import type { StoredRule } from "../lib/types"

async function main() {
  // 1. Password hashing & verification
  const hash = hashPassword("Sentinel@2026!")
  assert.equal(verifyPassword("Sentinel@2026!", hash), true)
  assert.equal(verifyPassword("wrong-pass", hash), false)

  // 2. Session signing & verification
  const token = await signSessionToken({
    sub: "usr-1",
    email: "analyst@apt-sentinel.local",
    name: "SOC Analyst",
    role: "analyst",
  })
  const payload = await verifySessionToken(token)
  assert.equal(payload?.email, "analyst@apt-sentinel.local")
  assert.equal(await verifySessionToken(`${token}tampered`), null)

  // 3. Sigma -> ELK compilation & validation
  const sigma = `title: PowerShell Encoded Command
id: 12345678-1234-1234-1234-123456789012
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-EncodedCommand'
  condition: selection
level: high`

  const valSigma = validateSigmaYaml(sigma)
  assert.equal(valSigma.valid, true)
  assert.deepEqual(valSigma.extractedTechniques, ["T1059.001"])

  const compiled = compileSigmaToElk(sigma)
  assert.equal(compiled.success, true)
  assert.ok(compiled.output.includes("process where"))
  assert.ok(compiled.output.includes("process.command_line"))

  // 4. ELK -> Sigma reverse compilation & validation
  const elk = `process where process.name == "powershell.exe" and process.command_line : "*-EncodedCommand*"`
  assert.equal(validateElkQuery(elk).valid, true)
  assert.equal(validateElkQuery(`process where (process.name == "unclosed"`).valid, false)

  const reversed = compileElkToSigma(elk, { title: "PS Test" })
  assert.equal(reversed.success, true)
  assert.ok(reversed.output.includes("CommandLine|contains"))

  // 5. Detection engine + RAG explanation
  const testRule: StoredRule = {
    id: "test-rule-1",
    title: "APT29 Encoded PowerShell",
    aptId: "apt29",
    phaseId: "execution",
    format: "elk",
    elkQuery: elk,
    source: "builtin",
    status: "active",
    level: "high",
    mitreTechniques: ["T1059.001"],
    confidenceModifier: 0,
    author: "test",
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  }

  const batch = testTelemetryEvents
  const evalMatch = evaluateRuleAgainstEvent(testRule, batch[0], [])
  assert.equal(evalMatch.matched, true)
  assert.ok(evalMatch.confidence >= 70)

  const rag = await generateRagExplanation({
    rule: testRule,
    event: batch[0],
    matchedClauses: evalMatch.matchedClauses,
    matchedIntel: evalMatch.matchedIntel,
    allIntel: [],
  })
  assert.ok(rag.summary.includes("APT29"))
  assert.ok(rag.citations.length >= 2)

  console.log("ALL ENGINE CHECKS PASSED:", {
    compiledElk: compiled.output,
    confidence: evalMatch.confidence,
    citations: rag.citations.length,
  })
}

main().catch((err) => {
  console.error(err)
  process.exit(1)
})
